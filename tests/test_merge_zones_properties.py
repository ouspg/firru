"""merge-zones, checked as a property over generated fleets.

The example tests in test_merge_zones.py pin particular shapes. These state
what the merge promises for any fleet, and let hypothesis look for a fleet
that breaks it. A policy is read as the set of (source, destination, protocol,
port) tuples it admits, first match wins, with tokens resolved through the
definitions and ANY the universe. For traffic from outside the zone:

- completeness: whatever a host policy admits, the zone policy admits too, so
  the central layer never drops what the host was written to accept;
- soundness: whatever else the zone policy admits reaches a destination that
  the admitting term's "also covers" comment declares. Nothing widens
  silently: not to a host that does not run the service, not to a ghost
  address in the zone, and not across address families.

Traffic from inside the zone never crosses the central firewall, so it is
outside both properties. examples/lspr24/verify/ checks the same properties
exhaustively on real policies.
"""

import ipaddress
import os
import textwrap

import pytest
import yaml

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402
from aerleon.lib import naming  # noqa: E402

from firru.cli.merge_zones import build_zones, emit_zone_yaml  # noqa: E402
from firru.policy import term_covers  # noqa: E402

ZONE = "NET_Z"
ZONE_V4 = "10.1.0.0/24"
ZONE_V6 = "2001:db8:1::/64"

# Sources a host term may name, with the addresses a probe uses for each.
# EXT_* and MGMT are outside the zone; ZONE_PEERS is the zone itself.
SOURCES = {
    "EXT_A": (["172.16.0.0/16"], ["172.16.3.4"]),
    "EXT_B": (["192.0.2.0/24", "2001:db8:ff::/64"], ["192.0.2.7", "2001:db8:ff::7"]),
    "MGMT": (["198.51.100.5/32"], ["198.51.100.5"]),
    "ZONE_PEERS": ([ZONE_V4], ["10.1.0.200"]),
}
# Probe sources no term names: ANY reaches them, nothing else should.
STRANGERS = ["203.0.113.9", "2001:db8:aa::9"]

SERVICES = {
    "SSH": [("tcp", 22)],
    "HTTPS": [("tcp", 443)],
    "DNS": [("tcp", 53), ("udp", 53)],
}
PROBE_PORTS = [("tcp", 22), ("tcp", 443), ("tcp", 53), ("udp", 53), ("tcp", 8080)]


def host_v4(i):
    return f"10.1.0.{10 + i}"


def host_v6(i):
    return f"2001:db8:1::{10 + i:x}"


GHOSTS_V4 = ["10.1.0.250", "10.1.0.251"]
GHOSTS_V6 = ["2001:db8:1::fa"]


# --------------------------------------------------------------------------
# Fleet generation
# --------------------------------------------------------------------------

source_choice = st.one_of(
    st.none(),                                      # no source-address: ANY
    st.just("ANY"),
    st.sampled_from(sorted(SOURCES)),
    st.lists(st.sampled_from(["EXT_A", "EXT_B", "MGMT"]),
             min_size=2, max_size=3, unique=True),
)

# A term on a named service, or on a bare numeric port with its protocol.
port_choice = st.one_of(
    st.tuples(st.sampled_from(["tcp", "udp"]), st.sampled_from(sorted(SERVICES))),
    st.tuples(st.just("tcp"), st.just(8080)),
)

host_terms = st.lists(st.tuples(port_choice, source_choice), min_size=0, max_size=4)


@st.composite
def fleets(draw):
    n = draw(st.integers(min_value=1, max_value=5))
    dual_zone = draw(st.booleans())
    hosts = []
    for i in range(n):
        v6 = dual_zone and draw(st.booleans())
        hosts.append({"i": i, "v6": v6, "terms": draw(host_terms)})
    # Zone-prefixed groups, the tokens collapse_destination may pick for a
    # shared term: any subset of hosts, sometimes with ghost addresses in it.
    groups = []
    for _ in range(draw(st.integers(min_value=0, max_value=3))):
        members = draw(st.lists(st.integers(0, n - 1), unique=True, min_size=1))
        ghosts = draw(st.lists(st.sampled_from(GHOSTS_V4), unique=True, max_size=1))
        groups.append((members, ghosts))
    return {"hosts": hosts, "dual_zone": dual_zone, "groups": groups}


def write_defs(root, fleet):
    d = root / "def"
    d.mkdir()
    svc = {"services": {name: [{"port": p, "protocol": pr} for pr, p in entries]
                        for name, entries in SERVICES.items()}}
    (d / "services.yml").write_text(yaml.safe_dump(svc))
    nets = {}
    zone = [{"address": ZONE_V4}] + ([{"address": ZONE_V6}] if fleet["dual_zone"] else [])
    nets[ZONE] = {"values": zone}
    for name, (cidrs, _) in SOURCES.items():
        nets[name] = {"values": [{"address": c} for c in cidrs]}
    for h in fleet["hosts"]:
        vals = [{"address": f"{host_v4(h['i'])}/32"}]
        if h["v6"]:
            vals.append({"address": f"{host_v6(h['i'])}/128"})
        nets[f"h{h['i']}"] = {"values": vals}
    for k, (members, ghosts) in enumerate(fleet["groups"]):
        vals = [{"address": f"{host_v4(m)}/32"} for m in members]
        vals += [{"address": f"{g}/32"} for g in ghosts]
        nets[f"{ZONE}_G{k}"] = {"values": vals}
    (d / "networks.yml").write_text(yaml.safe_dump({"networks": nets}))
    return naming.Naming(str(d))


def host_policy(h):
    terms = []
    for k, ((proto, port), src) in enumerate(h["terms"]):
        t = {"name": f"allow-{k}", "protocol": proto, "destination-port": port,
             "action": "accept"}
        if src is not None:
            t["source-address"] = src
        terms.append(t)
    return {
        "metadata": {"host": f"h{h['i']}", "zone": ZONE},
        "filters": [{"header": {"targets": {"nftables": "mixed input DROP"}},
                     "terms": terms}],
    }


def write_hosts(root, fleet):
    pol = root / "pol"
    pol.mkdir()
    paths = []
    for h in fleet["hosts"]:
        p = pol / f"h{h['i']}.yml"
        p.write_text(yaml.safe_dump(host_policy(h), sort_keys=False))
        paths.append(str(p))
    return paths


# --------------------------------------------------------------------------
# First-match evaluation
# --------------------------------------------------------------------------

def _tokens(value):
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        out = []
        for v in value:
            out.extend(str(v).split())
        return out
    return str(value).split()


def addr_match(defs, value, ip):
    toks = _tokens(value)
    if toks is None or "ANY" in toks:
        return True
    addr = ipaddress.ip_address(ip)
    if "ANY_V4" in toks and addr.version == 4:
        return True
    if "ANY_V6" in toks and addr.version == 6:
        return True
    for tok in toks:
        if tok in ("ANY_V4", "ANY_V6"):
            continue
        for net in defs.GetNetAddr(tok):
            n = ipaddress.ip_network(str(net), strict=False)
            if n.version == addr.version and addr in n:
                return True
    return False


def term_matches(defs, term, src, dst, proto, port):
    protos = term.get("protocol")
    if protos is not None:
        protos = protos if isinstance(protos, list) else [protos]
        if proto not in protos:
            return False
    if term.get("destination-port") is not None:
        if not term_covers(defs, term, proto, port):
            return False
    for field, addr in (("source-exclude", src), ("destination-exclude", dst)):
        if term.get(field) and addr_match(defs, term[field], addr):
            return False
    return (addr_match(defs, term.get("source-address"), src)
            and addr_match(defs, term.get("destination-address"), dst))


def first_match(defs, terms, src, dst, proto, port):
    for t in terms:
        if term_matches(defs, t, src, dst, proto, port):
            return t
    return None


def admits(term):
    return term is not None and term.get("action", "accept").lower() == "accept"


# --------------------------------------------------------------------------
# The properties
# --------------------------------------------------------------------------

def outside_zone(defs, ip):
    return not addr_match(defs, ZONE, ip)


def probe_sources():
    out = list(STRANGERS)
    for _, ips in SOURCES.values():
        out.extend(ips)
    return out


def declared_extra(defs, term, dst):
    """True if the term's 'also covers' note names dst, by token or address."""
    note = term.get("comment") or ""
    if not note.startswith("also covers:"):
        return False
    for item in note[len("also covers:"):].replace(",", " ").split():
        # an address or a prefix (merge-zones writes 10.1.0.11/32), else a token
        try:
            if ipaddress.ip_address(dst) in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            if addr_match(defs, item, dst):
                return True
    return False


# 100 fleets keep the suite quick; FIRRU_PROPERTY_EXAMPLES=300 for a thorough
# run (the `also covers` fault took about 300 to find when planted).
@settings(max_examples=int(os.environ.get("FIRRU_PROPERTY_EXAMPLES", "100")),
          deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture,
                                 HealthCheck.too_slow])
@given(fleet=fleets())
def test_zone_policy_is_complete_and_sound(fleet, tmp_path_factory):
    root = tmp_path_factory.mktemp("fleet")
    defs = write_defs(root, fleet)
    zones = build_zones(write_hosts(root, fleet), defs)
    if ZONE not in zones:
        return
    zone_doc = emit_zone_yaml(ZONE, zones[ZONE], terminal="drop", defs=defs)
    zone_terms = zone_doc["filters"][0]["terms"]

    owner = {}
    for h in fleet["hosts"]:
        owner[host_v4(h["i"])] = h
        if h["v6"]:
            owner[host_v6(h["i"])] = h
    dsts = list(owner) + GHOSTS_V4 + (GHOSTS_V6 if fleet["dual_zone"] else [])
    host_terms_of = {h["i"]: host_policy(h)["filters"][0]["terms"] for h in fleet["hosts"]}

    for src in probe_sources():
        if not outside_zone(defs, src):
            continue
        for dst in dsts:
            if ipaddress.ip_address(src).version != ipaddress.ip_address(dst).version:
                continue
            for proto, port in PROBE_PORTS:
                h = owner.get(dst)
                host_ok = h is not None and admits(
                    first_match(defs, host_terms_of[h["i"]], src, dst, proto, port))
                zt = first_match(defs, zone_terms, src, dst, proto, port)
                zone_ok = admits(zt)
                where = (f"src={src} dst={dst} {proto}/{port}\n"
                         f"zone policy:\n{textwrap.indent(yaml.safe_dump(zone_terms, sort_keys=False), '  ')}")
                if host_ok:
                    assert zone_ok, f"central layer drops what the host admits: {where}"
                elif zone_ok:
                    assert declared_extra(defs, zt, dst), (
                        f"zone admits what no host does, undeclared "
                        f"(matched {zt.get('name')!r}): {where}")
