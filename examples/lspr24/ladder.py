#!/usr/bin/env python3
"""
ladder — what each committed policy variant would have denied on the next day.

    python3 ladder.py                        # eval d2, flows from firru.toml's store
    python3 ladder.py --eval d1 --scored none

The counterfactual the exercise evaluation asks, scored against the policies
this example commits rather than a model of them: of the inbound TCP the
network answered in the eval window, which (host, port, source) tuples would
each variant have refused, split by whether the source is a red-team host?

    r1-synthesized   from the sockets, management limited to the
                     administrators site/policy.py names
    r2-tightened     r1 with sources narrowed to what the night window showed
    r3-apparent      INFERRED: what the traffic shows was running; it is built
                     from what was answered, so it should refuse next to nothing
    r4-block-early   r2 without the services the night window never saw

Each tuple's host is found by address, and each verdict is the first match in
that host's ingress terms, by the same code `flow-verdict --variant` runs.
Only ports the host listens on count (its loot, --loot): a policy is about
those, and a record without a handshake can show a host's own outbound
connection the wrong way round, landing on its client port. Tuples to an
address no policy covers are counted, not scored.

WHAT THIS CANNOT SHOW. No policy from this pipeline was ever deployed on
LSPR24, so this is the counterfactual arm only: what a variant *would* have
refused. Whether the refused traffic mattered (a scored service, a user) is
not in the data. The services the site scores are, as an assumption
(assumptions.yml `scored`, written to site/scored.yml): refusals on those are
reported separately (--scored, `none` for no such split).

The attacker column counts traffic whose peer is a red-team host (`rt_src`,
the dataset's Label). Traffic from a compromised internal host is labelled
clean, so lateral movement is in the clean column.
"""

import argparse
import collections
import ipaddress
import json
import pathlib
import sys

import yaml

from lspr24_to_flows import WINDOWS, flow_rows   # firru.toml's windows
from firru.cli.flow_verdict import ingress_verdict, load_matcher_dir, lookup_host
from firru.cli.naming_cache import cached_naming

VARIANTS = ("r1-synthesized", "r2-tightened", "r3-apparent", "r4-block-early")


def admitted_tuples(flows, window):
    """{(dst_ip, port, src_ip): is_attacker} for answered inbound TCP."""
    import duckdb
    rows = duckdb.connect().execute(f"""
        select dst_ip, dst_port, src_ip, bool_or(coalesce(rt_src, false))
          from {flow_rows(flows, window)}
         where protocol = 'tcp' and responded
         group by all""").fetchall()
    return {(d, int(p), s): rt for d, p, s, rt in rows}


def listening(policy_dir, loot):
    """host token -> TCP ports its loot lists as listening (loopback excluded).

    A policy file is named by the host's token and says the collector's label
    in metadata.host, which is what the loot file is named by."""
    out = {}
    for path in sorted(pathlib.Path(policy_dir).glob("*.yml")):
        label = (yaml.safe_load(path.read_text()).get("metadata") or {}).get("host")
        lf = pathlib.Path(loot) / f"{label}.json"
        if not label or not lf.exists():
            continue
        ports = {int(e["port"]) for e in json.loads(lf.read_text()).get("listen_ports") or []
                 if e.get("protocol") == "tcp"
                 and not str(e.get("bind_address", "")).startswith(("127.", "::1"))}
        out[path.stem] = out[label] = ports
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--flows", default="data/flows/",
                    help="the flow store (default: firru.toml's, data/flows/)")
    ap.add_argument("--eval", default="d2", choices=sorted(WINDOWS),
                    help="window the variants are scored against (default d2)")
    ap.add_argument("--defs", default="def/")
    ap.add_argument("--policies", default="policies/",
                    help="directory holding one subdirectory per variant")
    ap.add_argument("--loot", default="loot-assumed/",
                    help="the loot the policies were built from (listening ports)")
    ap.add_argument("--scored", metavar="FILE", default="site/scored.yml",
                    help="the services that had to stay reachable, as assumptions.py "
                         "writes them (default site/scored.yml; `none` for none)")
    args = ap.parse_args()

    # host token -> {proto/port: note}; a policy may be found by its label,
    # which host_metadata.json aliases to the token.
    protected = set()
    if args.scored != "none" and pathlib.Path(args.scored).exists():
        hm = json.loads((pathlib.Path(args.defs) / "host_metadata.json").read_text())
        doc = yaml.safe_load(pathlib.Path(args.scored).read_text()) or {}
        names = collections.defaultdict(set)
        for name, e in hm.items():
            names[(e.get("alias_of") if isinstance(e, dict) else None) or name].add(name)
        for host, ports in doc.items():
            for spec in ports:
                proto, port = spec.split("/")
                if proto == "tcp":
                    protected |= {(n, int(port)) for n in names[host] | {host}}

    defs = cached_naming(args.defs)
    matchers = {v: load_matcher_dir(str(pathlib.Path(args.policies) / v), defs)
                for v in VARIANTS}
    canon = lambda ip: str(ipaddress.ip_address(ip))

    # One tuple is (host, port, source): the same pair on two of a host's
    # addresses is one decision.
    listens = listening(pathlib.Path(args.policies) / "r1-synthesized", args.loot)
    tuples, unplaced, not_listening = {}, collections.Counter(), collections.Counter()
    for (dst, port, src), rt in admitted_tuples(args.flows, args.eval).items():
        host = lookup_host(canon(dst), matchers["r1-synthesized"])
        if host is None:
            unplaced["attacker" if rt else "clean"] += 1
            continue
        if port not in listens.get(host, ()):
            not_listening["attacker" if rt else "clean"] += 1
            continue
        key = (host, port, canon(src))
        tuples[key] = tuples.get(key, False) or rt

    total = collections.Counter("attacker" if rt else "clean" for rt in tuples.values())
    denied = {v: collections.Counter() for v in VARIANTS}
    on_protected = {v: collections.Counter() for v in VARIANTS}
    still_open = {v: collections.Counter() for v in VARIANTS}
    for (host, port, src), rt in tuples.items():
        side = "attacker" if rt else "clean"
        for v, m in matchers.items():
            verdict, _ = ingress_verdict(host, m, "tcp", port, src, defs)
            if verdict == "deny":
                denied[v][side] += 1
                if (host, port) in protected:
                    on_protected[v][side] += 1
            elif rt:
                still_open[v][port] += 1

    print(f"eval={args.eval}  flows={args.flows}  admitted inbound TCP tuples "
          f"(host, port, source)")
    print(f"attacker {total['attacker']:,}   clean {total['clean']:,}   "
          f"to no policy's address: attacker {unplaced['attacker']:,}, "
          f"clean {unplaced['clean']:,}; to a port the loot does not list: "
          f"attacker {not_listening['attacker']:,}, clean {not_listening['clean']:,}")
    if protected:
        on = collections.Counter("attacker" if rt else "clean"
                                 for (h, p, _), rt in tuples.items() if (h, p) in protected)
        print(f"to a scored service ({args.scored}): attacker {on['attacker']:,}, "
              f"clean {on['clean']:,}")
    print()
    print(f"{'':16}{'attacker denied':>22}{'clean denied':>22}")
    for v in VARIANTS:
        cells = []
        for side in ("attacker", "clean"):
            n, t = denied[v][side], total[side]
            cells.append(f"{n:>8,} ({n / t * 100 if t else 0:5.1f}%)")
        extra = ""
        if protected:
            extra = (f"   on scored: attacker {on_protected[v]['attacker']}, "
                     f"clean {on_protected[v]['clean']}")
        print(f"{v:16}{cells[0]:>22}{cells[1]:>22}{extra}")
    print("\nattacker tuples each variant still admits, by port:")
    for v in VARIANTS:
        top = ", ".join(f"{p} ({n})" for p, n in still_open[v].most_common(5))
        print(f"  {v:16} {top or '-'}")
    if not protected:
        print("\nNo scored services: the clean column counts every refusal, scored "
              "service or not.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
