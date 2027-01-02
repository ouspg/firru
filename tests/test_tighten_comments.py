"""Comment-contract behaviour for aerleon-tighten: rebuilding ingress terms
must refresh only [auto] lines and preserve human + [score] lines."""

import io
import textwrap

from ruamel.yaml import YAML

from firru.cli.propose import tighten_ingress


class StubDefs:
    def GetService(self, svc):
        raise Exception("not a group")

    def GetPortParents(self, *a):
        return []


class StubAnnotator:
    group_members = {}

    def annotate_ip(self, ip):
        return {"type": "EXTERNAL"}


POL = textwrap.dedent("""\
    terms:
      # [auto] IPv4 10.0.0.5 (postgres) | 900 flows
      # [score] DO NOT BLOCK - partner integration
      # keep ANY until Q3, vendor still migrating
      - name: allow-tcp-POSTGRES
        protocol: tcp
        destination-port: POSTGRES
        source-address: NET_APP
        action: accept
      - name: drop-ANY
        action: deny
""")


def _yaml():
    y = YAML()
    y.indent(mapping=2, sequence=4, offset=2)
    return y


def test_tighten_preserves_human_and_score_lines():
    y = _yaml()
    in_terms = y.load(POL)["terms"]

    # No flows observed → the "source unchanged" [auto] path.
    tightened, _, _ = tighten_ingress(
        in_terms, ingress_flows={}, annotator=StubAnnotator(), defs=StubDefs()
    )

    buf = io.StringIO()
    y.dump({"terms": tightened}, buf)
    out = buf.getvalue()

    # Human + [score] lines survived the rebuild
    assert "keep ANY until Q3, vendor still migrating" in out
    assert "[score] DO NOT BLOCK - partner integration" in out
    # Stale [auto] evidence replaced by the fresh [auto] line
    assert "900 flows" not in out
    assert "[auto] no flows observed in window" in out


def test_a_term_nothing_matched_is_a_log_drop_candidate_whatever_its_source():
    # One window without a flow does not show the service is unused, so the
    # finding is "log-drop it first", never "drop it"; and a listener left at
    # ANY that nothing reached is the same finding as a narrowed one.
    y = _yaml()
    terms = y.load("terms:\n"
                   "  - name: allow-tcp-POSTGRES\n    protocol: tcp\n"
                   "    destination-port: POSTGRES\n    source-address: NET_APP\n"
                   "    action: accept\n"
                   "  - name: allow-tcp-SSH\n    protocol: tcp\n"
                   "    destination-port: SSH\n    action: accept\n"
                   "  - name: drop-ANY\n    action: deny\n")["terms"]
    tightened, unused, _ = tighten_ingress(terms, ingress_flows={},
                                           annotator=StubAnnotator(), defs=StubDefs())
    assert [u["svc"] for u in unused] == ["POSTGRES", "SSH"]
    buf = io.StringIO()
    y.dump({"terms": tightened}, buf)
    assert buf.getvalue().count("; log-drop candidate") == 2


def test_a_host_without_addresses_has_no_evidence_and_no_log_drop_candidates():
    # No address in the definitions means no flow could be attributed to the
    # host. That is not "no flows observed", and nothing becomes a candidate.
    y = _yaml()
    terms = y.load("terms:\n"
                   "  - name: allow-tcp-SSH\n    protocol: tcp\n"
                   "    destination-port: SSH\n    action: accept\n"
                   "  - name: drop-ANY\n    action: deny\n")["terms"]
    tightened, unused, changed = tighten_ingress(terms, ingress_flows={},
                                                 annotator=StubAnnotator(),
                                                 defs=StubDefs(), blind=True)
    assert unused == [] and changed == 0
    buf = io.StringIO()
    y.dump({"terms": tightened}, buf)
    out = buf.getvalue()
    assert "no addresses for this host" in out
    assert "no flows observed" not in out and "log-drop candidate" not in out
    assert "allow-tcp-SSH" in out


def test_the_next_terms_auto_line_does_not_travel_with_this_term():
    # ruamel.yaml hangs the comment above term B on term A's source list.
    import ruamel.yaml
    from firru.comments import detached
    doc = ruamel.yaml.YAML().load("terms:\n  - name: a\n    source-address:\n      - X\n"
                             "# [auto] for b\n  - name: b\n    source-address: ANY\n")
    import io
    out = io.StringIO()
    ruamel.yaml.YAML().dump({"terms": [detached(doc["terms"][0])]}, out)
    assert "for b" not in out.getvalue()


def test_a_term_with_no_source_tightens_like_an_any_term():
    # No source-address is any source in aerleon; "was:" says so.
    class Host(StubAnnotator):
        def annotate_ip(self, ip):
            return {"type": "HOST", "host": "app1", "ip": ip}
    y = _yaml()
    terms = y.load("terms:\n  - name: t\n    protocol: tcp\n    destination-port: POSTGRES\n"
                   "    action: accept\n")["terms"]
    flows = {("tcp", "POSTGRES"): {"10.0.0.7": 3}}
    tightened, _, _ = tighten_ingress(terms, ingress_flows=flows,
                                      annotator=Host(), defs=StubDefs())
    buf = io.StringIO()
    y.dump({"terms": tightened}, buf)
    assert "source-address: app1  # was: ANY" in buf.getvalue()


def test_an_egress_note_is_a_review_line_not_a_rule_comment():
    """The unresolved-destination note is for the reviewer. As a term
    `comment:` aclgen would compile it into the ruleset, where anyone who can
    list it reads it, and nftables refuses one over 128 characters."""
    from collections import Counter

    from firru.cli.propose import build_egress_terms

    terms = build_egress_terms({("tcp", "HTTPS"): Counter({"203.0.113.7": 914})},
                               StubAnnotator(), StubDefs())
    term = next(t for t in terms if t["name"] == "allow-egress-tcp-HTTPS")
    assert "comment" not in term
    buf = io.StringIO()
    _yaml().dump({"terms": terms}, buf)
    assert "# [auto] ANY covers 1 unresolved dst" in buf.getvalue()


def test_a_pinned_term_keeps_its_source_and_says_what_tightening_would_set():
    # A port the site scores stays open to whoever it was open to: the
    # check's address is not the service's users, only the one client a
    # quiet window saw. The comment keeps the client list for review.
    class Host(StubAnnotator):
        def annotate_ip(self, ip):
            return {"type": "HOST", "host": "checker", "ip": ip}
    y = _yaml()
    terms = y.load("terms:\n"
                   "  - name: allow-tcp-HTTPS\n    protocol: tcp\n"
                   "    destination-port: HTTPS\n    action: accept\n"
                   "  - name: allow-tcp-POSTGRES\n    protocol: tcp\n"
                   "    destination-port: POSTGRES\n    action: accept\n")["terms"]
    flows = {("tcp", "HTTPS"): {"10.0.0.9": 600}}
    pin = lambda t: "the site scores tcp/443 (check)" if t["name"] == "allow-tcp-HTTPS" else None
    tightened, unused, changed = tighten_ingress(terms, ingress_flows=flows,
                                                 annotator=Host(), defs=StubDefs(),
                                                 pinned=pin)
    assert changed == 0
    assert [u["svc"] for u in unused] == ["POSTGRES"]
    https = next(t for t in tightened if t["name"] == "allow-tcp-HTTPS")
    assert "source-address" not in https
    buf = io.StringIO()
    y.dump({"terms": tightened}, buf)
    out = buf.getvalue()
    assert ("pinned, the site scores tcp/443 (check) — source unchanged; "
            "tightening would set: checker") in out


def test_a_pinned_term_nothing_matched_is_not_a_log_drop_candidate():
    y = _yaml()
    terms = y.load("terms:\n  - name: allow-tcp-SSH\n    protocol: tcp\n"
                   "    destination-port: SSH\n    action: accept\n")["terms"]
    tightened, unused, _ = tighten_ingress(terms, ingress_flows={},
                                           annotator=StubAnnotator(), defs=StubDefs(),
                                           pinned=lambda t: "its [score] note")
    assert unused == []
    buf = io.StringIO()
    y.dump({"terms": tightened}, buf)
    out = buf.getvalue()
    assert "pinned, its [score] note" in out and "log-drop candidate" not in out


def test_a_pinned_restricted_term_gains_its_checker_and_loses_nothing():
    # A management term limited to the zone's administrators, scored by a
    # checker from another zone: narrowing would drop the administrators,
    # keeping it as it is would fail the check.
    class Host(StubAnnotator):
        def annotate_ip(self, ip):
            return {"type": "HOST", "host": "checker", "ip": ip}
    y = _yaml()
    terms = y.load("terms:\n  - name: allow-tcp-SSH\n    protocol: tcp\n"
                   "    destination-port: SSH\n    source-address: [ADMINS]\n"
                   "    action: accept\n")["terms"]
    tightened, _, changed = tighten_ingress(
        terms, ingress_flows={("tcp", "SSH"): {"10.0.0.9": 50}},
        annotator=Host(), defs=StubDefs(), pinned=lambda t: "the site scores tcp/22 (check)")
    assert list(tightened[0]["source-address"]) == ["ADMINS", "checker"]
    assert changed == 1
    buf = io.StringIO()
    y.dump({"terms": tightened}, buf)
    assert "source kept, added what the window showed: checker" in buf.getvalue()


def test_a_pinned_restricted_term_whose_sources_name_no_token_keeps_its_source():
    # Every source unresolved (best_tokens gives no tokens): nothing to add,
    # and nothing to say tightening would set.
    y = _yaml()
    terms = y.load("terms:\n  - name: allow-tcp-SSH\n    protocol: tcp\n"
                   "    destination-port: SSH\n    source-address: [ADMINS]\n"
                   "    action: accept\n")["terms"]
    tightened, _, changed = tighten_ingress(
        terms, ingress_flows={("tcp", "SSH"): {"203.0.113.9": 50}},
        annotator=StubAnnotator(), defs=StubDefs(),
        pinned=lambda t: "the site scores tcp/22 (check)")
    assert list(tightened[0]["source-address"]) == ["ADMINS"]
    assert changed == 0
    buf = io.StringIO()
    y.dump({"terms": tightened}, buf)
    out = buf.getvalue()
    assert "source unchanged" in out and "tightening would set" not in out
