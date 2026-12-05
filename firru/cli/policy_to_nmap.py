#!/usr/bin/env python3
"""
policy-to-nmap — Generate nmap acceptance test commands from aerleon policies.

Given a source IP (where you are running nmap from), reads one or more aerleon
policy YAML files and emits nmap commands for ports that should be closed from
that source (default) or open (--open).

Works with host policies (policies/pol/*.yml), zone/merge policies
(zones/*.yml), or any mix — pass whatever is relevant to the segment under test.

Usage:
    policy-to-nmap --source 10.1.1.1 --policies 'policies/pol/*.yml' --defs def/
    policy-to-nmap --source 10.1.1.1 --policies zones/NET_DMZ.yml --defs def/
    policy-to-nmap --source 10.1.1.1 --segment DMZ --defs def/
"""

import argparse
import collections
import glob as _glob
import ipaddress
import sys

import yaml
from aerleon.lib import naming

from firru.policy import is_input_filter, is_output_filter


SKIP_TOKENS = {"ANY", "ANY_V4", "ANY_V6", "LOOPBACK"}


def _net(addr_str):
    return ipaddress.ip_network(str(addr_str), strict=False)


def resolve_token_addrs(token, defs):
    try:
        return [_net(a) for a in defs.GetNetAddr(token)]
    except Exception:
        return []


def resolve_service_ports(token, proto, defs):
    try:
        return defs.GetServiceByProto(token, proto) or []
    except Exception:
        return []


def source_zone(src_ip, defs, zone_names):
    """Return the zone name whose subnet contains src_ip, or None."""
    ip = ipaddress.ip_address(src_ip)
    for zone in zone_names:
        for net in resolve_token_addrs(zone, defs):
            if ip in net:
                return zone
    return None


def token_matches_source(token, src_ip, defs):
    """True if src_ip is covered by the token's addresses."""
    ip = ipaddress.ip_address(src_ip)
    for net in resolve_token_addrs(token, defs):
        if net.version == ip.version and ip in net:
            return True
    return False


# Source tokens that stand for every address, of one family or both. Any other
# token, LOOPBACK included, is matched by the addresses it resolves to: a probe
# from the network never comes from 127.0.0.1, so an allow-loopback term must
# not admit it.
ANY_SOURCE = {"ANY": (4, 6), "ANY_V4": (4,), "ANY_V6": (6,)}


def src_matches(term_src, src_ip, defs):
    """True if src_ip is covered by the term's source-address (absent = any)."""
    if not term_src:
        return True
    version = ipaddress.ip_address(src_ip).version
    tokens = term_src if isinstance(term_src, list) else str(term_src).split()
    for t in tokens:
        if t in ANY_SOURCE:
            if version in ANY_SOURCE[t]:
                return True
        elif token_matches_source(t, src_ip, defs):
            return True
    return False


def dst_ips(token, defs, af=None):
    """Return host IPs for a destination token, optionally filtered by AF."""
    addrs = resolve_token_addrs(token, defs)
    result = []
    for net in addrs:
        if net.prefixlen == (32 if net.version == 4 else 128):
            if af is None or net.version == af:
                result.append(str(net.network_address))
    return result


def _term_protos(term):
    """The term's protocols, lowercased; None when it names none (any)."""
    p = term.get("protocol") or term.get("proto")
    if not p:
        return None
    return [str(x).lower() for x in ([p] if isinstance(p, str) else p)]


def _term_ports(term, proto, defs):
    """Port strings the term's destination-port resolves to for proto, or
    None when the term names no port (it matches every port)."""
    tok = term.get("destination-port")
    if not tok:
        return None
    ports = set()
    for t in (tok if isinstance(tok, list) else str(tok).split()):
        ports.update(str(p) for p in resolve_service_ports(t, proto, defs))
    return ports


def _port_in(port, ports):
    n = int(port)
    for p in ports:
        lo, _, hi = str(p).partition("-")
        if int(lo) <= n <= int(hi or lo):
            return True
    return False


def _enforced_terms(doc):
    """Terms in policy order, from every filter that can see inbound traffic:
    ingress and transit (zone) filters, and those whose direction the document
    does not state. An egress-only filter never decides a probe from outside."""
    for filt in doc.get("filters", []):
        if is_output_filter(filt) and not is_input_filter(filt):
            continue
        yield from filt.get("terms", [])


def _term_targets(term, doc, defs, af):
    dst = term.get("destination-address") or doc.get("metadata", {}).get("host")
    if not dst:
        return []
    out = []
    for dt in (dst if isinstance(dst, list) else str(dst).split()):
        if dt not in SKIP_TOKENS:
            out.extend((ip, dt) for ip in dst_ips(dt, defs, af))
    return out


def _verdict(terms, dst_ip, proto, port, src_ip, defs, targets):
    """First match, as the firewall evaluates it: the action of the first term
    whose target, protocol, port and source all match; closed if none does."""
    for k, term in enumerate(terms):
        if dst_ip not in targets[k]:
            continue
        protos = _term_protos(term)
        if protos is not None and proto not in protos:
            continue
        ports = _term_ports(term, proto, defs)
        if ports is not None and not _port_in(port, ports):
            continue
        if not src_matches(term.get("source-address"), src_ip, defs):
            continue
        excl = term.get("source-exclude")
        if excl and src_matches(excl, src_ip, defs):
            continue
        action = str(term.get("action", "accept")).lower()
        return "closed" if action in ("drop", "deny", "reject") else "open"
    return "closed"


def collect_testcases(docs, src_ip, defs, all_zone_names):
    """
    Returns list of dicts:
        {dst_ip, proto, ports, expected: 'open'|'closed'}

    The candidates are the fixed ports some accept term opens on a target in
    the source's own address family (nmap cannot probe across families). Each
    is then decided for src_ip by first match over the policy's terms in
    order, deny terms included:

    SHOULD BE OPEN:   the first matching term accepts src_ip.
    SHOULD BE CLOSED: a deny term matches first, or no term admits src_ip, so
                      the firewall's default deny should block it.
    """
    af = ipaddress.ip_address(src_ip).version
    found = collections.defaultdict(lambda: collections.defaultdict(set))
    ip_label = {}

    for _, doc in docs:
        terms = list(_enforced_terms(doc))
        targets = [{ip for ip, _ in _term_targets(t, doc, defs, af)} for t in terms]
        candidates = set()
        for k, term in enumerate(terms):
            if str(term.get("action", "accept")).lower() in ("drop", "deny", "reject"):
                continue
            if not term.get("destination-port"):
                continue
            for proto in _term_protos(term) or ["tcp"]:
                fixed = [p for p in _term_ports(term, proto, defs) if "-" not in p]
                for ip, label in _term_targets(term, doc, defs, af):
                    ip_label[ip] = label
                    candidates.update((ip, proto, p) for p in fixed)
        for ip, proto, port in candidates:
            verdict = _verdict(terms, ip, proto, port, src_ip, defs, targets)
            found[(ip, proto)][verdict].add(port)

    cases = []
    for expected in ("open", "closed"):
        for (dst_ip, proto), by in sorted(found.items()):
            if by[expected]:
                cases.append({"dst_ip": dst_ip, "label": ip_label.get(dst_ip, dst_ip),
                              "proto": proto, "expected": expected,
                              "ports": sorted(by[expected], key=int)})
    return cases


def emit_nmap(cases, src_ip, show_open=False):
    lines = [f"# nmap test cases for source {src_ip}", ""]

    # Group by (expected, proto, frozenset(ports)) -> list of (dst_ip, label)
    by_portset = collections.defaultdict(list)
    for c in cases:
        key = (c["expected"], c["proto"], tuple(c["ports"]))
        by_portset[key].append((c["dst_ip"], c["label"]))

    expected_order = []
    if show_open:
        expected_order.append("open")
    expected_order.append("closed")

    for expected in expected_order:
        label = "SHOULD BE OPEN" if expected == "open" else "SHOULD BE CLOSED"
        entries = {k: v for k, v in by_portset.items() if k[0] == expected}
        if not entries:
            continue
        lines.append(f"# {label}")
        for (exp, proto, ports), targets in sorted(entries.items(),
                key=lambda x: (x[0][1], int(x[0][2][0].split("-")[0]) if x[0][2] else 0)):
            port_str = ",".join(ports)
            flag = "-sU" if proto == "udp" else "-sT"
            host_str = " ".join(ip for ip, _ in sorted(targets))
            comments = " ".join(
                f"{lbl}={ip}" if lbl != ip else ip
                for ip, lbl in sorted(targets)
            )
            lines.append(f"# {proto}: {comments}")
            lines.append(f"nmap {flag} -p {port_str} {host_str}")
        lines.append("")

    return lines


def main():
    parser = argparse.ArgumentParser(
        description="Generate nmap acceptance test commands from aerleon policies.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--source", required=True, metavar="IP",
                        help="Source IP address (where you are running nmap from)")
    parser.add_argument("--segment", default=None, metavar="NAME",
                        help="Segment name — globs zones/*NAME* for policy files")
    parser.add_argument("--policies", nargs="+", default=None, metavar="FILE",
                        help="Policy YAML files or glob patterns (overrides --segment)")
    parser.add_argument("--defs", default="def",
                        help="Aerleon definitions directory (default: def)")
    parser.add_argument("--open", action="store_true",
                        help="Also emit SHOULD BE OPEN commands (default: closed only)")
    args = parser.parse_args()

    if not args.segment and not args.policies:
        parser.error("specify --segment NAME or --policies files")

    zone_pats = args.policies if args.policies else [f"zones/*{args.segment}*"]
    zone_yamls = []
    for pat in zone_pats:
        zone_yamls.extend(_glob.glob(pat))
    zone_yamls = sorted(set(zone_yamls))
    if not zone_yamls:
        print(f"No policy files found for: {zone_pats}", file=sys.stderr)
        sys.exit(1)

    defs = naming.Naming(args.defs)

    docs = []
    zone_names = set()
    for path in zone_yamls:
        with open(path) as f:
            doc = yaml.safe_load(f)
        docs.append((path, doc))
        zone = doc.get("metadata", {}).get("zone")
        if zone:
            zone_names.add(zone)

    src_zone = source_zone(args.source, defs, zone_names)
    if src_zone:
        print(f"# Source {args.source} is in zone {src_zone}", file=sys.stderr)
    else:
        print(f"# Warning: source {args.source} not found in any zone subnet", file=sys.stderr)

    cases = collect_testcases(docs, args.source, defs, zone_names)
    print(f"# {len(cases)} test cases", file=sys.stderr)

    lines = emit_nmap(cases, args.source, show_open=args.open)
    print("\n".join(lines))


if __name__ == "__main__":
    main()
