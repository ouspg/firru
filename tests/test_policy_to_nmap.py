"""policy-to-nmap: the expected result of each test case is the policy's own
first-match verdict, and every target is in the source's address family.

The generator used to read only accept terms. A port that a deny term closes
before a later accept was expected open, and a source from one family got test
cases against the other family's addresses, which nmap cannot probe. Each case
is now decided by first match over the terms in order, as the firewall does,
and checked here against flow_verdict's independent evaluator.
"""
import ipaddress

import pytest

from firru.cli import flow_verdict as fv
from firru.cli import policy_to_nmap as P

NETS = {
    "WEB": ["192.0.2.80/32", "2001:db8::80/128"],
    "ADMINS": ["198.51.100.0/24", "2001:db8:a::/48"],
    "BAD": ["198.51.100.66/32"],
    "LOOPBACK": ["127.0.0.0/8", "::1/128"],
    "ANY_V4": ["0.0.0.0/0"],
    "ANY_V6": ["::/0"],
}
SERVICES = {"SSH": ["22/tcp"], "HTTPS": ["443/tcp"], "DB": ["5432/tcp"], "ALT": ["8443/tcp"]}


class FakeDefs:
    def GetNetAddr(self, tok):
        if tok not in NETS:
            raise KeyError(tok)
        return [ipaddress.ip_network(n) for n in NETS[tok]]

    def GetServiceByProto(self, tok, proto):
        return [e.split("/")[0] for e in SERVICES.get(tok, []) if e.endswith("/" + proto)]

    def GetService(self, tok):
        if tok not in SERVICES:
            raise KeyError(tok)
        return SERVICES[tok]


DOC = {
    "metadata": {"host": "WEB"},
    "filters": [
        {"header": {"targets": {"nftables": "inet input"}},
         "terms": [
             {"name": "allow-loopback", "source-address": "LOOPBACK", "action": "accept"},
             {"name": "deny-bad-ssh", "source-address": "BAD", "protocol": "tcp",
              "destination-port": "SSH", "action": "deny"},
             {"name": "allow-ssh", "source-address": "ADMINS", "protocol": "tcp",
              "destination-port": "SSH", "action": "accept"},
             {"name": "allow-https", "protocol": "tcp", "destination-port": "HTTPS",
              "action": "accept"},
             {"name": "allow-db-v4", "source-address": "ANY_V4", "protocol": "tcp",
              "destination-port": "DB", "action": "accept"},
             {"name": "allow-alt-v6", "source-address": "ANY_V6", "protocol": "tcp",
              "destination-port": "ALT", "action": "accept"},
             {"name": "drop-ANY", "action": "deny"},
         ]},
        {"header": {"targets": {"nftables": "inet output"}},
         "terms": [{"name": "allow-out", "action": "accept"}]},
    ],
}

SOURCES = ["198.51.100.10", "198.51.100.66", "203.0.113.5",
           "2001:db8:a::10", "2001:db8:ff::5"]


@pytest.fixture(autouse=True)
def _clear_caches():
    fv._NETS_CACHE.clear(); fv._PORTS_CACHE.clear(); fv._VERDICTS.clear()
    yield
    fv._NETS_CACHE.clear(); fv._PORTS_CACHE.clear(); fv._VERDICTS.clear()


def cases(src):
    return {(c["dst_ip"], c["proto"], int(p)): c["expected"]
            for c in P.collect_testcases([("web.yml", DOC)], src, FakeDefs(), set())
            for p in c["ports"]}


@pytest.mark.parametrize("src", SOURCES)
def test_targets_stay_in_the_source_family(src):
    fam = ipaddress.ip_address(src).version
    assert cases(src)
    assert {ipaddress.ip_address(d).version for d, _, _ in cases(src)} == {fam}


def test_deny_before_accept_is_expected_closed():
    assert cases("198.51.100.66")[("192.0.2.80", "tcp", 22)] == "closed"
    assert cases("198.51.100.10")[("192.0.2.80", "tcp", 22)] == "open"


def test_loopback_term_does_not_admit_the_network():
    assert cases("203.0.113.5")[("192.0.2.80", "tcp", 22)] == "closed"


def test_family_wide_sources_admit_only_their_family():
    assert cases("203.0.113.5")[("192.0.2.80", "tcp", 5432)] == "open"
    assert cases("2001:db8:ff::5")[("2001:db8::80", "tcp", 5432)] == "closed"
    assert cases("2001:db8:ff::5")[("2001:db8::80", "tcp", 8443)] == "open"
    assert cases("203.0.113.5")[("192.0.2.80", "tcp", 8443)] == "closed"


@pytest.mark.parametrize("src", SOURCES)
def test_cases_agree_with_flow_verdict(src):
    defs = FakeDefs()
    matcher = fv.build_matcher([DOC], defs)
    for (dst, proto, port), expected in cases(src).items():
        host = fv.lookup_host(dst, matcher)
        verdict, term = fv.ingress_verdict(host, matcher, proto, port, src, defs, dst)
        assert verdict == ("allow" if expected == "open" else "deny"), (dst, port, term)
