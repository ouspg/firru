"""Which ports synthesis treats as a client's: the host's own dynamic range,
per protocol, and no range-wide token passing for a service name."""
import pathlib

import pytest
from aerleon.lib import naming

from firru.cli.synth import synth_entries

DEF = pathlib.Path(__file__).parent.parent / "def"


@pytest.fixture(scope="module")
def defs():
    return naming.Naming(str(DEF))


def ports(defs, os_name, listeners, ephemeral=None):
    meta = {"hostname": "h", "os": os_name}
    if ephemeral:
        meta["ephemeral"] = ephemeral
    doc = {"metadata": meta, "listen_ports": [
        {"protocol": p, "port": n, "bind_address": "0.0.0.0/0"} for p, n in listeners]}
    return set(synth_entries(doc, defs)[3])


def test_a_linux_client_socket_in_the_windows_range_is_not_a_service(defs):
    # avahi's udp/58065: inside Linux's 32768-60999, and WINDOWS-RPC-DYNAMIC
    # (narrower than the Linux range) must not rescue it.
    assert ports(defs, "linux", [("udp", 58065), ("udp", 5353)]) == {("udp", 5353)}


def test_registered_ports_inside_a_range_are_kept(defs):
    assert ("tcp", 33060) in ports(defs, "linux", [("tcp", 33060)])
    assert ("tcp", 47001) in ports(defs, "windows", [("tcp", 47001)])


def test_the_hosts_own_range_wins_per_protocol(defs):
    # Exchange setup moves TCP to 6005-64325 and leaves UDP at 49152-64325.
    exch = {"tcp": [6005, 64325], "udp": [49152, 64325]}
    got = ports(defs, "windows", [("tcp", 23456), ("udp", 23456), ("tcp", 65000)], exch)
    assert got == {("udp", 23456), ("tcp", 65000)}


def test_what_the_range_left_out_is_named_in_the_policy(defs):
    # Nothing in the dynamic range vanishes: a Windows RPC endpoint and a UDP
    # client get no term, but the policy says which listeners those were.
    import io
    from firru.cli.synth import synth_host, yaml_handler
    doc = {"metadata": {"hostname": "w", "os": "windows"}, "listen_ports": [
        {"protocol": "tcp", "port": 49670, "bind_address": "0.0.0.0/0",
         "process": {"name": "lsass.exe"}},
        {"protocol": "udp", "port": 50001, "bind_address": "0.0.0.0/0",
         "process": {"name": "svchost.exe"}}]}
    _, pol, unknown = synth_host(doc, defs)
    buf = io.StringIO()
    yaml_handler.dump(pol, buf)
    assert ("dynamic range, no term: tcp 49670 (lsass.exe); udp 50001 (svchost.exe)"
            in buf.getvalue())
    assert not unknown                    # an RPC endpoint is not asked about
