"""Exact equivalence of LSPR24 zone and host ingress policies, IPv4 and IPv6.

Two first-match policies over prefixes, port ranges and protocols cut the
header space into finitely many regions that both treat uniformly: the
elementary intervals between all prefix and port-range boundaries, crossed
with the protocols either names plus one neither does. Evaluating one point
per region is therefore exhaustive, the finite-witness form of what Batfish
does with BDDs. Batfish evaluates IPv4 filters only, so this checker is
cross-checked against it on IPv4 and then run on IPv6 as well.

Same scope as render.py/check.py: sources outside the zone and not loopback,
link-local or multicast; destinations the host's own addresses; the zone's
log-accept terminal read as a deny; platform-excluded terms dropped.

usage: python exact.py LSPR24_DIR OUT_JSON   (firru's venv)
"""

import glob
import ipaddress
import json
import os
import sys

import yaml
from aerleon.lib import naming

from firru.policy import port_ranges

src_dir, out_json = sys.argv[1], sys.argv[2]
defs = naming.Naming(os.path.join(src_dir, "def"))

BITS = {4: 32, 6: 128}
UNROUTABLE = {4: ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"],
              6: ["::1/128", "fe80::/10", "ff00::/8"]}
ICMP = {4: "icmp", 6: "icmpv6"}
OTHER_PROTO = "gre"   # a protocol no term names: only protocol-less terms match it


def input_filter(doc):
    for f in doc["filters"]:
        for tgt, opts in f["header"]["targets"].items():
            words = str(opts).split()
            if "input" in words or "in" in words:
                return tgt, f["terms"]
    raise ValueError("no input filter")


def zone_files(root):
    """merge-zones' zone includes, zones/<variant>/includes/<zone>.yml, without
    a firewall's own policy."""
    for zpath in sorted(glob.glob(os.path.join(root, "zones", "*", "includes", "*.yml"))):
        zdoc = yaml.safe_load(open(zpath))
        if not (zdoc.get("metadata") or {}).get("firewall"):
            yield os.path.basename(os.path.dirname(os.path.dirname(zpath))), zpath, zdoc


def zone_ingress(zdoc):
    """A zone's ingress filter: the first, on the forward hook (merge-zones)."""
    return zdoc["filters_include_only"][0]


def is_zone_terminal(t, zone):
    return t["name"] == f"{zone}-log-accept-ANY"


def tokens(value):
    if value is None:
        return None
    vals = value if isinstance(value, list) else [value]
    out = []
    for v in vals:
        out.extend(str(v).split())
    return out


_cache = {}


def intervals(value, fam):
    """Integer intervals a source/destination field covers in family fam,
    or None for any address."""
    toks = tokens(value)
    if toks is None or "ANY" in toks:
        return None
    key = (tuple(toks), fam)
    if key in _cache:
        return _cache[key]
    ivs = []
    for t in toks:
        if t in ("ANY_V4", "ANY_V6"):
            if t == f"ANY_V{fam}":
                ivs.append((0, 2 ** BITS[fam] - 1))
            continue
        for n in defs.GetNetAddr(t):
            if n.version == fam:
                net = ipaddress.ip_network(str(n), strict=False)
                ivs.append((int(net.network_address), int(net.broadcast_address)))
    _cache[key] = ivs
    return ivs


def in_ivs(x, ivs):
    return ivs is None or any(lo <= x <= hi for lo, hi in ivs)


class Term:
    def __init__(self, t, fam):
        self.name = t["name"]
        self.accept = t.get("action", "accept").lower() == "accept"
        p = t.get("protocol")
        self.protos = None if p is None else set(p if isinstance(p, list) else [p])
        dp = t.get("destination-port")
        self.ports = None if dp is None else port_ranges(defs, dp, t.get("protocol")
                                                         if isinstance(p, str) else None)
        self.src = intervals(t.get("source-address"), fam)
        self.dst = intervals(t.get("destination-address"), fam)
        # A term whose addresses name nothing in this family does not exist in
        # it, and neither does an ICMP term of the other family (aerleon drops both).
        other_icmp = ICMP[10 - fam]
        self.absent = (self.src == [] or self.dst == []
                       or (self.protos is not None and self.protos <= {other_icmp}))
        # An exclude takes addresses out of the term (merge-zones' ghost drop
        # excludes the zone's own hosts). One naming nothing here excludes nothing.
        self.src_x = intervals(t.get("source-exclude"), fam) or []
        self.dst_x = intervals(t.get("destination-exclude"), fam) or []
        if t.get("source-port") is not None:
            raise NotImplementedError(f"source-port in {self.name}")

    def matches(self, s, d, proto, port):
        if self.absent:
            return False
        if self.protos is not None and proto not in self.protos:
            return False
        if self.ports is not None:
            if port is None or not any(rp == proto and lo <= port <= hi
                                       for rp, lo, hi in self.ports):
                return False
        return (in_ivs(s, self.src) and in_ivs(d, self.dst)
                and not in_ivs(s, self.src_x) and not in_ivs(d, self.dst_x))


def verdict(terms, s, d, proto, port, windows=False):
    if windows:
        # Windows Defender Firewall: a matching block rule wins over any allow,
        # whatever the order; unmatched traffic takes the profile default (block).
        hits = [t for t in terms if t.matches(s, d, proto, port)]
        blocks = [t for t in hits if not t.accept]
        if blocks:
            return False, blocks[0].name
        if hits:
            return True, hits[0].name
        return False, "(default block)"
    for t in terms:
        if t.matches(s, d, proto, port):
            return t.accept, t.name
    return False, "(default deny)"


def witnesses(ivs_lists, lo, hi):
    """One point per elementary interval of [lo, hi] cut by every interval."""
    cuts = {lo, hi + 1}
    for ivs in ivs_lists:
        for a, b in ivs or []:
            for c in (a, b + 1):
                if lo <= c <= hi + 1:
                    cuts.add(c)
    cuts = sorted(cuts)
    return cuts[:-1]


def check_pair(hterms_raw, zterms_raw, zone_tok, host_tok, fam, windows):
    hterms = [Term(t, fam) for t in hterms_raw]
    zterms = [Term(t, fam) for t in zterms_raw]
    host_ivs = intervals(host_tok, fam)
    if not host_ivs:
        return "no-addresses", None
    excluded = (intervals(zone_tok, fam) or []) + [
        (int(n.network_address), int(n.broadcast_address))
        for n in map(ipaddress.ip_network, UNROUTABLE[fam])]
    allterms = hterms + zterms
    srcs = [s for s in witnesses([t.src for t in allterms] + [t.src_x for t in allterms]
                                 + [excluded],
                                 0, 2 ** BITS[fam] - 1)
            if not in_ivs(s, excluded)]
    dsts = []
    for lo, hi in host_ivs:
        dsts += witnesses([t.dst for t in allterms] + [t.dst_x for t in allterms], lo, hi)
    protos = {"tcp", "udp", ICMP[fam], OTHER_PROTO}
    for t in allterms:
        if not t.absent:
            protos |= t.protos or set()
    protos.discard(ICMP[10 - fam])
    services = []
    for p in sorted(protos):
        if p in ("tcp", "udp"):
            rngs = [[(lo, hi) for rp, lo, hi in (t.ports or ()) if rp == p]
                    for t in allterms]
            services += [(p, port) for port in witnesses(rngs, 0, 65535)]
        else:
            services.append((p, None))
    n = 0
    found = {}
    for s in srcs:
        for d in dsts:
            for p, port in services:
                n += 1
                ha, hn = verdict(hterms, s, d, p, port, windows)
                if windows and ha != verdict(hterms, s, d, p, port)[0]:
                    order_sensitive.add(host_tok)
                za, zn = verdict(zterms, s, d, p, port)
                if ha != za:
                    kind = "completeness" if ha else "soundness"
                    found.setdefault(kind, {"src": str(ipaddress.ip_address(s)),
                                            "dst": str(ipaddress.ip_address(d)),
                                            "proto": p, "port": port,
                                            "host_term": hn, "zone_term": zn})
    if not found:
        return "equal", {"points": n}
    return "+".join(sorted(found)), {"points": n, "examples": found}


results = []
order_sensitive = set()
for variant, zpath, zdoc in zone_files(src_dir):
    zone = zdoc["metadata"]["zone"]
    zraw = zone_ingress(zdoc)["terms"]
    zraw = [({"name": "terminal-deny (was log-accept-ANY)", "action": "deny"}
             if is_zone_terminal(t, zone) else t) for t in zraw
            if "nftables" not in (t.get("platform-exclude") or [])]
    for host in zdoc["metadata"]["hosts"]:
        hdoc = yaml.safe_load(open(os.path.join(src_dir, "policies", variant, f"{host}.yml")))
        platform, hraw = input_filter(hdoc)
        hraw = [t for t in hraw if platform not in (t.get("platform-exclude") or [])]
        for fam in (4, 6):
            status, detail = check_pair(hraw, zraw, zone, host, fam,
                                        platform == "windows_advfirewall")
            results.append({"variant": variant, "zone": zone, "host": host,
                            "family": fam, "status": status, "detail": detail})

json.dump(results, open(out_json, "w"), indent=1)
from collections import Counter
for fam in (4, 6):
    c = Counter((r["variant"], r["status"]) for r in results if r["family"] == fam)
    for v in sorted({r["variant"] for r in results}):
        print(f"IPv{fam} {v}", {k[1]: n for k, n in sorted(c.items()) if k[0] == v})
print("windows hosts where first-match and block precedence disagree:",
      sorted(order_sensitive) or "none")
pts = [r["detail"]["points"] for r in results if r["detail"]]
print(f"{len(results)} checks, {sum(pts):,} points evaluated, max {max(pts):,} per check")
