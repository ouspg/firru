"""A policy whose collector label is not unique is matched by its file's
inventory token, as propose does."""
import textwrap

from aerleon.lib import naming

from firru.cli import flow_verdict as fv


def _defs(tmp_path):
    d = tmp_path / "def"
    d.mkdir()
    (d / "services.yml").write_text("services:\n  SSH:\n    - port: 22\n      protocol: tcp\n")
    (d / "networks.yml").write_text(textwrap.dedent("""\
        networks:
          dc1_int_beg:
            values:
              - address: 10.5.12.2/32
          dc1_int_baf:
            values:
              - address: 10.5.11.2/32
    """))
    return naming.Naming(str(d))


def _policy(host):
    return {"metadata": {"host": host},
            "filters": [{"header": {"targets": {"nftables": "mixed input noverbose"}},
                         "terms": [{"name": "allow-tcp-SSH", "protocol": "tcp",
                                    "destination-port": "SSH", "action": "accept"}]}]}


def test_a_label_that_resolves_to_nothing_falls_back_to_the_file_stem(tmp_path):
    defs = _defs(tmp_path)
    m = fv.build_matcher([_policy("dc1")], defs, ["dc1_int_beg"])
    assert fv.lookup_host("10.5.12.2", m) == "dc1_int_beg"
    assert fv.ingress_verdict("dc1_int_beg", m, "tcp", 22, "192.0.2.1", defs)[0] == "allow"
    assert fv.lookup_host("10.5.11.2", m) is None


def test_without_names_the_label_is_all_there_is(tmp_path):
    m = fv.build_matcher([_policy("dc1")], _defs(tmp_path))
    assert fv.lookup_host("10.5.12.2", m) is None


def test_a_label_that_resolves_is_kept(tmp_path):
    m = fv.build_matcher([_policy("dc1_int_baf")], _defs(tmp_path), ["other_name"])
    assert fv.lookup_host("10.5.11.2", m) == "dc1_int_baf"


def test_the_directory_loader_passes_file_stems(tmp_path):
    import yaml
    defs = _defs(tmp_path)
    pol = tmp_path / "pol"
    pol.mkdir()
    (pol / "dc1_int_beg.yml").write_text(yaml.safe_dump(_policy("dc1")))
    m = fv.load_matcher_dir(str(pol), defs)
    assert fv.lookup_host("10.5.12.2", m) == "dc1_int_beg"
