"""Comment-contract behaviour for aerleon-tighten: rebuilding ingress terms
must refresh only [auto] lines and preserve human + [score] lines."""

import io
import textwrap

from ruyaml import YAML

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
    # ruyaml hangs the comment above term B on term A's source list.
    import ruyaml
    from firru.comments import detached
    doc = ruyaml.YAML().load("terms:\n  - name: a\n    source-address:\n      - X\n"
                             "# [auto] for b\n  - name: b\n    source-address: ANY\n")
    import io
    out = io.StringIO()
    ruyaml.YAML().dump({"terms": [detached(doc["terms"][0])]}, out)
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
    term = next(t for t in terms if t["name"] == "allow-tcp-HTTPS")
    assert "comment" not in term
    buf = io.StringIO()
    _yaml().dump({"terms": terms}, buf)
    assert "# [auto] ANY covers 1 unresolved dst" in buf.getvalue()
