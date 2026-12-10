#!/usr/bin/env python3
"""
assumptions — apply assumptions.yml: everything the case study assumes.

    python3 assumptions.py --loot loot-ossec/ --defs def/ \
        --assumptions assumptions.yml --out loot-assumed/ [--flows data/flows/ --window night]

The dataset records listening sockets and traffic. It does not record a host's
dynamic port range, the Windows services that never changed while syscollector
watched, or who administered the hosts beyond the green team it labels, and
the policies need all three. Each is written down in assumptions.yml with its source and reasoning,
and this is the only code that turns them into data:

  loot-assumed/   a copy of the measured loot (loot-ossec/ is left as it is)
                  with metadata.ephemeral and metadata.ephemeral_source set,
                  and Windows hosts filled in from their baseline. A filled-in
                  listener carries the `inferred` flag and `inferred_from`, the
                  run it came from; an observed listener always wins. One the
                  baseline bound to its own lab or link-local address is
                  rebound to the host's (`bind_from` keeps the original).
  def/            addresses and segments written into networks.yml: a host
                  given an address gets its own token, and its /32 joins the
                  zone its identity names; a segment is a network token in
                  no zone;
                  MGMT_HOSTS defined, and every host's management source set to
                  it in host_metadata.json; with a zone_mgmt section, also
                  <ZONE>_MGMT, each zone's management entry point. A host's
                  `zone_mgmt` in host_metadata.json names its zone's, or for a
                  boundary device those of the subnets it sits in.
                  site/policy.py names these as the management sources.

With --flows, the Windows fill is checked against the traffic: a filled-in
port that never answered and an answering port nothing explains are listed,
so the assumption is tested by the data rather than only asserted.
"""

import argparse
import collections
import gzip
import ipaddress
import json
import pathlib
import re
import sys

import yaml

from firru.defs_dir import STOCK_BASELINE
from firru.ephemeral import parse_range


def baseline(run):
    """A baseline run's listeners, from firru's stock-install records."""
    path = pathlib.Path(STOCK_BASELINE) / f"{run}.json.gz"
    if not path.is_file():
        sys.exit(f"assumptions: no baseline record {run} in {STOCK_BASELINE}")
    docs = json.loads(gzip.open(path).read())["documents"]
    return next(iter(docs.values()))["listen_ports"]


def reachable(entry):
    bind = str(entry.get("bind_address") or "")
    return not bind.startswith(("127.", "::1"))


def key(entry):
    return entry["protocol"], int(entry["port"])


def own_addresses(defs, host):
    """The loot host's own addresses, by family, from its inventory token:
    the short label's alias_of, else the label itself. Link-local left out."""
    nets = (yaml.safe_load((defs / "networks.yml").read_text()) or {}).get("networks", {})
    hm = json.loads((defs / "host_metadata.json").read_text())
    token = (hm.get(host) or {}).get("alias_of", host)
    own = {4: [], 6: []}
    for v in (nets.get(token) or {}).get("values") or []:
        try:
            ip = ipaddress.ip_address(v.get("address", ""))
        except ValueError:
            continue
        if not ip.is_link_local:
            own[ip.version].append(ip)
    return own


def rebind(e, own):
    """A baseline listener as it would bind on this host. A baseline run is
    a stock install on its own lab network, so a listener bound to one of
    its addresses binds to the same family's addresses here. The lab VM has
    no global IPv6, so its link-local bind is the listener binding per IPv6
    address, and it binds to the host's IPv6 addresses. Wildcard and
    loopback binds are the same on every host."""
    bind = e.get("bind_address") or ""
    text = bind.split("/")[0].split("%")[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return [e]
    if ip.is_unspecified or ip.is_loopback:
        return [e]
    width = 32 if ip.version == 4 else 128
    return [dict(e, bind_address=f"{mine}/{width}", bind_from=bind) for mine in own[ip.version]]


def windows_fill(spec, dyn):
    """The listeners `spec` assumes, outside the host's dynamic range."""
    def in_dyn(e):
        lo, hi = dyn.get(e["protocol"], (65536, 65536))
        return lo <= int(e["port"]) <= hi

    chosen = {}                                   # (proto, port, bind) -> (entry, run)
    for e in baseline(spec["base"]):
        if reachable(e) and not in_dyn(e):
            chosen.setdefault((*key(e), e.get("bind_address")), (e, spec["base"]))
    for layer in spec.get("layers", []):
        stock = {key(e) for e in baseline(layer["minus"])} if layer.get("minus") else set()
        only = {(s.split("/")[0], int(s.split("/")[1])) for s in layer.get("only", [])}
        for e in baseline(layer["run"]):
            k = key(e)
            if not reachable(e) or in_dyn(e) or k in stock or (only and k not in only):
                continue
            chosen.setdefault((*k, e.get("bind_address")), (e, layer["run"]))
    return chosen


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--loot", required=True, metavar="DIR")
    ap.add_argument("--defs", required=True, metavar="DIR")
    ap.add_argument("--assumptions", required=True, metavar="FILE")
    ap.add_argument("--out", required=True, metavar="DIR")
    ap.add_argument("--flows", metavar="FLOWS",
                    help="check the Windows fill against these flows (a store or JSONL)")
    ap.add_argument("--window", metavar="NAME",
                    help="only the flows of this firru.toml window")
    args = ap.parse_args()

    a = yaml.safe_load(pathlib.Path(args.assumptions).read_text())
    for section in ("dynamic_ranges", "windows", "mgmt_hosts"):
        if section not in a:
            sys.exit(f"assumptions: {args.assumptions} has no {section}")

    ranges = a["dynamic_ranges"]

    def range_for(host, os_name):
        e = (ranges.get("hosts") or {}).get(host) or ranges.get((os_name or "").lower())
        if not e:
            return None, None
        return ({p: list(parse_range(e[p])) for p in ("tcp", "udp") if e.get(p)},
                e["source"])

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.json"):
        old.unlink()
    filled = {}
    stats = collections.Counter()
    for path in sorted(pathlib.Path(args.loot).glob("*.json")):
        doc = json.loads(path.read_text())
        meta = doc["metadata"]
        host = path.stem
        assumed = []
        dyn, source = range_for(host, meta.get("os"))
        if dyn:
            meta["ephemeral"] = dyn
            meta["ephemeral_source"] = "assumed: " + source
            assumed.append("dynamic_ranges")
        spec = (a["windows"] or {}).get(host)
        if spec:
            seen = {key(e) for e in doc["listen_ports"]}
            own = own_addresses(pathlib.Path(args.defs), host)
            add, added = [], set()
            for (proto, port, _), (e, run) in sorted(windows_fill(spec, dyn or {}).items(),
                                                     key=lambda kv: (kv[0][0], kv[0][1], str(kv[0][2]))):
                if (proto, port) in seen:
                    continue
                for r in rebind(e, own):
                    if (proto, port, r.get("bind_address")) in added:
                        continue
                    added.add((proto, port, r.get("bind_address")))
                    add.append(dict(r, flags=sorted(set(r.get("flags") or []) | {"inferred"}),
                                    inferred_from=run))
            doc["listen_ports"].extend(add)
            filled[host] = {(e["protocol"], int(e["port"])) for e in add}
            stats["listeners filled in"] += len(add)
            assumed.append("windows")
        if assumed:
            meta["assumed"] = assumed
        (out / path.name).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        stats["hosts"] += 1

    # MGMT_HOSTS: the blue team's own sources.
    m = a["mgmt_hosts"]
    nets = pathlib.Path(args.defs) / "networks.yml"
    text = nets.read_text()
    # Empty as defs_from_expoid writes it, or filled by an earlier run.
    block = re.compile(r"^  MGMT_HOSTS:[^\n]*\n    values:(?: \[\]\n|\n(?:      - [^\n]*\n)+)", re.M)
    if not block.search(text):
        sys.exit(f"assumptions: {nets} defines no MGMT_HOSTS")
    values = "".join(f"      - address: {ipaddress.ip_address(x)}\n" for x in m["addresses"])
    text = block.sub(f"  MGMT_HOSTS:   # assumed: {m['source']} (assumptions.yml)\n"
                     f"    values:\n{values}", text, count=1)

    # <ZONE>_MGMT: each zone's management entry point, where assumed. A zone
    # is a subnet, so there is at most one. Written after everything
    # else in networks.yml, and removed first, so a rerun replaces rather than
    # repeats them.
    zm = a.get("zone_mgmt") or {}
    entry_of = {}                      # (ZONE, /24) -> token
    text = re.sub(r"^  [A-Z0-9_]+_MGMT:   # assumed:[^\n]*\n    values:\n(?:      - [^\n]*\n)+",
                  "", text, flags=re.M)
    for z, x in sorted((zm.get("addresses") or {}).items()):
        Z, ip = z.upper(), ipaddress.ip_address(x)
        tok = f"{Z}_MGMT"
        entry_of[(Z, ipaddress.ip_network(f"{ip}/24", strict=False))] = tok
        text = text.rstrip("\n") + (f"\n  {tok}:   # assumed: {zm['source']} "
                                     f"(assumptions.yml)\n    values:\n      - address: {ip}\n")
    text = addresses(text, a.get("addresses") or {},
                     json.loads((pathlib.Path(args.defs) / "host_metadata.json").read_text()))
    text = segments(text, a.get("segments") or {})
    nets.write_text(text)
    for host, entry in sorted((a.get("no_flow_data") or {}).items()):
        print(f"{host}: address {entry.get('address')} withheld, no flow data "
              f"(assumptions.yml no_flow_data)")

    # Each host's own IPv4 addresses, from the token networks.yml gives it.
    defined = yaml.safe_load(text)["networks"]
    host_v4 = {t: [ipaddress.ip_address(v["address"]) for v in (e.get("values") or [])
                   if "address" in v and "/" not in v["address"] and ":" not in v["address"]]
               for t, e in defined.items()}

    hm_path = pathlib.Path(args.defs) / "host_metadata.json"
    hm = json.loads(hm_path.read_text())
    for token, entry in hm.items():
        if isinstance(entry, dict) and "alias_of" not in entry:
            entry["mgmt"] = "MGMT_HOSTS"
            z = (entry.get("zone") or "").upper()
            # A boundary device is in no zone, and names the entry point of
            # every subnet it sits in; a zone's host names its own zone's.
            mine = sorted({tok for (Z, net), tok in entry_of.items()
                           if Z == z or entry.get("boundary")
                           for addr in host_v4.get(token, ()) if addr in net})
            entry["zone_mgmt"] = mine or None
    # Loot names a host by its short label, so synthesis reads the alias's
    # entry: it has to say what the host's does.
    for token, entry in hm.items():
        if isinstance(entry, dict) and entry.get("alias_of") in hm:
            for k in ("mgmt", "zone_mgmt"):
                entry[k] = hm[entry["alias_of"]].get(k)
    hm_path.write_text(json.dumps(hm, indent=2, sort_keys=True) + "\n")

    print(f"{stats['hosts']} hosts -> {out}: {stats['listeners filled in']} Windows "
          f"listeners filled in on {len(filled)} hosts; MGMT_HOSTS = "
          f"{len(m['addresses'])} addresses; {len(entry_of)} management "
          f"entry points")

    if args.flows and filled:
        check(args.flows, filled, out, pathlib.Path(args.defs), hm, args.window)
    if a.get("scored"):
        if not args.flows:
            sys.exit("assumptions: the scored section is read from the flows: give --flows")
        scored(args.flows, a["scored"], yaml.safe_load(text)["networks"], hm,
               pathlib.Path(args.assumptions).parent / "site" / "policy.py",
               pathlib.Path(args.defs))
    return 0


ASSUMED = "# assumed (assumptions.yml)"


def addresses(text, addrs, hm):
    """networks.yml with each assumed host address written in.

    The host gets a token of its own, and its /32 joins the zone
    identity-assertions.yml or the inventory gave it (host_metadata.json):
    the address is the assumption, the zone is not. Every line written is
    marked and removed first, so a rerun replaces rather than repeats them."""
    # host tokens first, whole: their header line is the only marked one
    text = re.sub(rf"^  [^\n]+:   {re.escape(ASSUMED)}\n    values:\n(?:      - [^\n]*\n)+",
                  "", text, flags=re.M)
    text = "".join(l for l in text.splitlines(keepends=True) if ASSUMED not in l)
    for host, entry in sorted(addrs.items()):
        ip = ipaddress.ip_address(entry["address"])
        zone = (hm.get(host) or {}).get("zone")
        if not zone:
            sys.exit(f"assumptions: addresses: {host} has no zone in host_metadata.json "
                     f"(run resolve-identity first)")
        for group, item in ((zone, f"address: {ipaddress.ip_network(ip)}"),
                            (f"{zone.upper()}_HOSTS", host)):
            head = re.search(rf"^  {re.escape(group)}:[^\n]*\n    values:\n", text, re.M)
            if not head:
                sys.exit(f"assumptions: addresses: networks.yml defines no {group}")
            text = text[:head.end()] + f"      - {item}   {ASSUMED}\n" + text[head.end():]
        text = text.rstrip("\n") + (f"\n  {host}:   {ASSUMED}\n"
                                     f"    values:\n      - address: {ip}\n")
    return text


def segments(text, segs):
    """networks.yml with each assumed segment as a network token of its own."""
    for name, entry in sorted(segs.items()):
        net = ipaddress.ip_network(entry["address"])
        text = text.rstrip("\n") + (f"\n  {name}:   {ASSUMED}\n"
                                     f"    values:\n      - address: {net}\n")
    return text


def scored(flows, rule, nets, hm, out, defs):
    """site/scored.yml: per host, the ports a green-team host got an answer
    from in the rule's window, less the management services site/policy.py
    names, which its management sources decide. site/policy.py reads it, and
    propose never narrows those terms.

    Only aggregates are written: the port, the flows, the hours."""
    import importlib.util
    import math
    import duckdb
    from firru.cli.naming_cache import cached_naming
    from lspr24_to_flows import TIMES, flow_rows
    site = out.parent / "policy.py"
    spec = importlib.util.spec_from_file_location("site_policy", site)
    policy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(policy)
    naming = cached_naming(str(defs))
    mgmt = {(e.split("/")[1], int(e.split("/")[0]))
            for svc in policy.MGMT_SERVICES for e in naming.GetService(svc)}
    start, end = (t.timestamp() for t in TIMES.window(rule["window"]))
    hours = math.ceil((end - start) / 3600)
    canon = lambda x: ipaddress.ip_address(x.split("/")[0]).compressed
    green = sorted({canon(v["address"]) for t, e in nets.items() if t.endswith("_GT")
                    for v in e.get("values") or [] if "address" in v})
    owner = {canon(v["address"]): t for t, e in hm.items()
             if isinstance(e, dict) and "alias_of" not in e
             for v in (nets.get(t) or {}).get("values") or []
             if "address" in v and "/" not in v["address"]}
    con = duckdb.connect()
    con.execute("create table green(ip varchar)")
    con.executemany("insert into green values (?)", [(g,) for g in green])
    rows = con.execute(f"""
        with f as (select protocol, dst_ip, dst_port, timestamp from {flow_rows(flows, rule['window'])}
                    where responded and protocol in ('tcp', 'udp')
                      and src_ip in (select ip from green))
        select protocol, dst_ip, dst_port,
               list(distinct cast(floor((timestamp - {start}) / 3600) as int)) hrs,
               count(*) n
          from f group by all""").fetchall()
    per = collections.defaultdict(lambda: [set(), 0])
    for proto, dst, port, hrs, n in rows:
        host = owner.get(canon(dst))
        if host:
            per[(host, proto, int(port))][0].update(hrs)
            per[(host, proto, int(port))][1] += n
    doc, management = {}, 0
    for (host, proto, port), (hrs, n) in sorted(per.items()):
        if (proto, port) in mgmt:
            management += 1
            continue
        doc.setdefault(host, {})[f"{proto}/{port}"] = (
            f"assumed: green-team activity, {n} answered flows in {len(hrs)} of "
            f"{hours} hours of {rule['window']}")
    out.with_name("scored.yml").write_text(
        "# Derived from the flows by assumptions.py, under the rule in\n"
        "# assumptions.yml `scored`: an assumption about what the site scores,\n"
        "# not its scoring configuration, which the dataset does not record.\n"
        "# Rewritten on every run; edit the rule, not this file.\n"
        + yaml.safe_dump(doc, sort_keys=True, width=200))
    print(f"\nscored: {sum(map(len, doc.values()))} ports on {len(doc)} hosts answered "
          f"a green-team host in {rule['window']}; {management} management ports "
          f"left to the management sources -> {out.with_name('scored.yml')}")


def check(flows, filled, out, defs, hm, window=None):
    """Filled-in ports against what answered, per Windows host."""
    import duckdb
    from lspr24_to_flows import flow_rows
    rows = flow_rows(flows, window)
    nets = yaml.safe_load((defs / "networks.yml").read_text())["networks"]
    con = duckdb.connect()
    print("\nWindows fill against the flows (TCP ports that answered):")
    for host, inferred in sorted(filled.items()):
        token = (hm.get(host) or {}).get("alias_of") or host
        addrs = [ipaddress.ip_address(v["address"].split("/")[0]).compressed
                 for v in (nets.get(token) or {}).get("values", []) if "address" in v]
        doc = json.loads((out / f"{host}.json").read_text())
        dyn = doc["metadata"].get("ephemeral", {}).get("tcp", [65536, 65536])
        listening = {key(e) for e in doc["listen_ports"]}
        if not addrs:
            print(f"  {host}: no addresses in the inventory, not checked")
            continue
        ph = ",".join("?" * len(addrs))
        answered = {p for (p,) in con.execute(
            f"select distinct dst_port from {rows} "
            f"where protocol='tcp' and responded and dst_ip in ({ph})", addrs).fetchall()
            if not dyn[0] <= p <= dyn[1]}
        quiet = sorted(p for proto, p in inferred if proto == "tcp" and p not in answered)
        unexplained = sorted(p for p in answered if ("tcp", p) not in listening)
        print(f"  {host:10} answered {len(answered):2}  inferred, never answered {quiet or '-'}"
              f"  answered, nothing listening {unexplained or '-'}")


if __name__ == "__main__":
    sys.exit(main())
