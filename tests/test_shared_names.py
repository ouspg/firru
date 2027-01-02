"""
An ingress and an egress term never share a name.

aerleon's nftables makes a chain of each term, named after it, and puts every
filter of a family in one table; `nft -f` appends the second chain of a name to
the first. A policy with `allow-udp-NTP` on both sides then admits inbound what
only the egress term accepts, without an error from either tool.
"""
import json
import re
from collections import Counter

import pytest
import yaml

from firru.cli.edit import main as edit_main
from firru.cli.propose import build_egress_terms
from firru.cli.propose_sh import egress_lines
from firru.cli.synth import build_policy
from firru.policy import EGRESS_PREFIX, shared_term_names


def doc(ingress, egress, in_opts="mixed input DROP", out_opts="mixed output", target="nftables"):
    def terms(names):
        return [{"name": n, "protocol": "tcp", "destination-port": p, "action": "accept"}
                for n, p in names]
    return {"filters": [{"header": {"targets": {target: in_opts}}, "terms": terms(ingress)},
                        {"header": {"targets": {target: out_opts}}, "terms": terms(egress)}]}


@pytest.fixture
def defs_dir(tmp_path):
    d = tmp_path / "def"
    d.mkdir()
    (d / "n.yml").write_text(yaml.safe_dump({
        "networks": {"A": {"values": [{"address": "10.1.0.0/16"}]}},
        "services": {"SSH": [{"protocol": "tcp", "port": 22}],
                     "HTTPS": [{"protocol": "tcp", "port": 443}]}}))
    return d


def run(monkeypatch, *args):
    monkeypatch.setattr("sys.argv", ["firru", *map(str, args)])
    try:
        return edit_main()
    except SystemExit as e:
        return e.code


def test_only_filters_of_one_nftables_table_share():
    both = [("x", "SSH")]
    assert shared_term_names(doc(both, both)) == ["x"]
    assert shared_term_names(doc(both, [("y", "SSH")])) == []
    # `inet` compiles to table ip, `mixed` to table inet: two chains.
    assert shared_term_names(doc(both, both, "inet input", "mixed output")) == []
    assert shared_term_names(doc(both, both, "in mixed", "out mixed", "windows_advfirewall")) == []


def names(filt):
    return {t["name"] for t in filt["terms"]}


@pytest.mark.parametrize("os_name", ["linux", "windows", None])
def test_synthesis_names_every_egress_term_apart(os_name):
    ingress, egress = map(names, build_policy("h", [], os_name, {})["filters"])
    assert not ingress & egress
    assert egress and all(n.startswith(EGRESS_PREFIX) for n in egress)


class Annotator:
    group_members = {}

    def annotate_ip(self, ip):
        return {"type": "EXTERNAL", "ip": ip}


@pytest.mark.parametrize("flows", [{}, {("udp", "NTP"): Counter({"203.0.113.7": 3}),
                                        ("tcp", "A-SERVICE-WITH-A-LONG-NAME"): Counter({"203.0.113.7": 3})}])
def test_proposed_egress_terms_are_named_apart(flows):
    terms = build_egress_terms(flows, Annotator(), None)
    assert all(t["name"].startswith(EGRESS_PREFIX) for t in terms)


def test_services_with_a_long_common_start_keep_their_own_names():
    flows = {("tcp", f"WINDOWS-HYPERV-REPLICA-{s}"): Counter({"203.0.113.7": 3})
             for s in ("HTTP", "HTTPS")}
    got = [t["name"] for t in build_egress_terms(flows, Annotator(), None)]
    assert len(got) == len(set(got)) and "allow-egress-tcp-WINDOWS-HYPERV-REPLICA-HTTPS" in got


def test_a_synthesized_policy_compiles_to_one_chain_per_term():
    from aerleon import api
    from aerleon.lib import naming

    from firru.defs_dir import STOCK
    policy = json.loads(json.dumps(build_policy("h", [], "linux", {})))
    out = "".join(api.Generate([{"filename": "h", "filters": policy["filters"]}],
                               naming.Naming(str(STOCK))).values())
    chains = re.findall(r"chain (\S+) \{", out)
    assert len(chains) > 6 and len(chains) == len(set(chains))


def write(path, d):
    path.write_text(yaml.safe_dump(d, sort_keys=False))
    return path


def test_add_term_refuses_the_name_of_an_ingress_term(tmp_path, defs_dir, monkeypatch, capsys):
    pol = write(tmp_path / "pol.yml", doc([("x", "SSH")], [("y", "SSH")]))
    new = write(tmp_path / "new.yml", doc([], [("x", "HTTPS")]))
    before = pol.read_text()
    assert run(monkeypatch, "add-term", pol, "x", "--from", new, "--direction", "out",
               "--defs", defs_dir) == 1
    assert "not written: x" in capsys.readouterr().err and pol.read_text() == before


def test_an_edit_of_a_policy_that_shares_names_says_so(tmp_path, defs_dir, monkeypatch, capsys):
    pol = write(tmp_path / "pol.yml", doc([("x", "SSH"), ("z", "HTTPS")], [("x", "SSH")]))
    assert run(monkeypatch, "rm", pol, "z") == 0
    assert "x: used in more than one filter" in capsys.readouterr().err


def test_the_proposed_rename_takes_the_old_terms_place(tmp_path, defs_dir, monkeypatch):
    """What migrates an existing policy: run uncommented, no shared name is left."""
    from aerleon.lib import naming
    old, new = doc([("x", "SSH")], [("x", "SSH")]), doc([("x", "SSH")], [("allow-egress-x", "SSH")])
    pol, prop = write(tmp_path / "pol.yml", old), write(tmp_path / "new.yml", new)
    line, = egress_lines(pol, prop, defs_dir, old, new, naming.Naming(str(defs_dir)))
    assert "--replace x " in line
    assert run(monkeypatch, *line.split("  # ")[0].removeprefix("# firru ").split()) == 0
    assert [names(f) for f in yaml.safe_load(pol.read_text())["filters"]] == [{"x"}, {"allow-egress-x"}]
