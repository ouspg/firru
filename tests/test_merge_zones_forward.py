"""merge-zones writes one ruleset for the central firewall, on the forward hook.

The zones are include files and pol/<NAME>.yml includes them, because every
Aerleon nftables policy lands in one table with chains named after its terms:
compiled separately and loaded together, per-zone policies merged their chains
(one zone's ghost drop ran before the next zone's allows). On the forward hook
every chain sees every packet, so each zone's chains must decide only for the
zone. The last test checks that with packets, in a throwaway namespace.
"""

import os
import shutil
import subprocess
import sys
import textwrap

import pytest
import yaml

from firru.cli.merge_zones import FORWARD_HEADER, emit_zone_yaml, build_zones

DEFS = {
    "services.yml": """\
        services:
          SSH:
            - {port: 22, protocol: tcp}
          HTTPS:
            - {port: 443, protocol: tcp}
          SMB:
            - {port: 445, protocol: tcp}
    """,
    "networks.yml": """\
        networks:
          DMZ:
            values:
              - address: 10.20.1.0/24
          web1:
            values:
              - address: 10.20.1.10/32
          CLIENTS:
            values:
              - address: 10.20.3.0/24
          ws1:
            values:
              - address: 10.20.3.21/32
          ADMINS:
            values:
              - address: 198.51.100.0/24
          fw1:
            values:
              - address: 10.20.0.1/32
    """,
}


def _host(path, host, zone, terms):
    path.write_text(yaml.safe_dump({
        "metadata": {"host": host, "zone": zone},
        "filters": [{"header": {"targets": {"nftables": "mixed input"}},
                     "terms": terms + [{"name": "log-drop-ANY", "action": "deny",
                                        "logging": True}]}]}))


@pytest.fixture
def site(tmp_path):
    d = tmp_path / "def"
    d.mkdir()
    for name, text in DEFS.items():
        (d / name).write_text(textwrap.dedent(text))
    pol = tmp_path / "policies" / "pol"
    pol.mkdir(parents=True)
    _host(pol / "web1.yml", "web1", "DMZ",
          [{"name": "allow-tcp-HTTPS", "protocol": "tcp", "destination-port": "HTTPS",
            "action": "accept"}])
    _host(pol / "ws1.yml", "ws1", "CLIENTS",
          [{"name": "allow-tcp-SMB", "protocol": "tcp", "destination-port": "SMB",
            "action": "accept"}])
    fw = tmp_path / "policies" / "fw"
    fw.mkdir()
    _host(fw / "fw1.yml", "fw1", "DMZ",
          [{"name": "allow-tcp-SSH", "protocol": "tcp", "destination-port": "SSH",
            "source-address": "ADMINS", "action": "accept"}])
    return tmp_path


def _merge(site, *extra):
    r = subprocess.run(
        [sys.executable, "-m", "firru.cli.merge_zones",
         "--hosts", str(site / "policies" / "pol" / "*.yml"), "--defs", str(site / "def"),
         "--outdir", str(site / "zones"), "--terminal", "log-drop", *extra],
        capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r


def test_a_zone_decides_only_for_its_own_addresses(site):
    from aerleon.lib import naming
    defs = naming.Naming(str(site / "def"))
    zones = build_zones([str(site / "policies" / "pol" / "ws1.yml")], defs)
    doc = emit_zone_yaml("CLIENTS", zones["CLIENTS"], terminal="drop", defs=defs)
    (ingress,) = doc["filters"]
    assert ingress["header"]["targets"] == {"nftables": FORWARD_HEADER}
    terms = {t["name"]: t for t in ingress["terms"]}
    assert all(n.startswith("CLIENTS-") for n in terms)
    ghost = terms["CLIENTS-drop-ghost-hosts"]
    assert ghost["destination-address"] == "CLIENTS"
    assert ghost["destination-exclude"] == "ws1"       # known hosts follow the stage
    assert ingress["terms"][-1]["destination-address"] == "CLIENTS"


def test_another_target_is_refused_rather_than_guessed(site):
    from aerleon.lib import naming
    defs = naming.Naming(str(site / "def"))
    zones = build_zones([str(site / "policies" / "pol" / "ws1.yml")], defs)
    with pytest.raises(ValueError, match="nftables"):
        emit_zone_yaml("CLIENTS", zones["CLIENTS"], target="iptables", defs=defs)


def test_one_ruleset_includes_every_zone_and_the_firewall(site):
    _merge(site, "--firewall", str(site / "policies" / "fw" / "fw1.yml"))
    z = site / "zones"
    assert sorted(os.listdir(z / "includes")) == ["CLIENTS.yml", "DMZ.yml", "fw1.yml"]
    master = yaml.safe_load((z / "pol" / "fw1.yml").read_text())
    assert master == {"filters": [{"include": "includes/CLIENTS.yml"},
                                  {"include": "includes/DMZ.yml"},
                                  {"include": "includes/fw1.yml"}]}
    fw = yaml.safe_load((z / "includes" / "fw1.yml").read_text())
    (f,) = fw["filters_include_only"]
    assert f["header"]["targets"]["nftables"] == "mixed input"
    assert [t["name"] for t in f["terms"]] == ["fw1-allow-tcp-SSH", "fw1-log-drop-ANY"]
    # the firewall is not a member of a zone it filters for
    assert "fw1" not in yaml.safe_load((z / "includes" / "DMZ.yml").read_text())["metadata"]["hosts"]


def test_an_old_pol_outdir_writes_beside_it(site):
    r = subprocess.run(
        [sys.executable, "-m", "firru.cli.merge_zones",
         "--hosts", str(site / "policies" / "pol" / "*.yml"), "--defs", str(site / "def"),
         "--outdir", str(site / "zones" / "pol")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert (site / "zones" / "includes" / "DMZ.yml").exists()
    assert (site / "zones" / "pol" / "firewall.yml").exists()
    assert not (site / "zones" / "pol" / "pol").exists()


def _compile(site):
    from aerleon import api  # noqa: F401  (aclgen ships with aerleon)
    out = site / "out"
    aclgen = shutil.which("aclgen") or os.path.join(os.path.dirname(sys.executable), "aclgen")
    r = subprocess.run([aclgen, "--base_directory", str(site / "zones"),
                        "--definitions_directory", str(site / "def"),
                        "--output_directory", str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    return out


def test_the_compiled_ruleset_shares_no_chain_between_zones(site):
    _merge(site, "--firewall", str(site / "policies" / "fw" / "fw1.yml"))
    out = _compile(site)
    assert os.listdir(out) == ["fw1.nft"]          # the includes compile only through it
    text = (out / "fw1.nft").read_text()
    chains = [ln.split()[1] for ln in text.splitlines() if ln.strip().startswith("chain ")]
    assert len(chains) == len(set(chains))
    assert text.count("hook forward") == 2 and text.count("hook input") == 1
    assert text.count("hook forward priority 0; policy accept;") == 2


# --- packets ----------------------------------------------------------------

NETNS = r'''
set -eu
ip link set lo up
unshare -n sleep 30 & OUT=$!
unshare -n sleep 30 & IN=$!
sleep 0.3
ip link add o0 type veth peer name o1 netns $OUT
ip link add i0 type veth peer name i1 netns $IN
ip addr add 198.51.100.1/24 dev o0; ip link set o0 up
ip addr add 10.20.0.1/16 dev i0; ip link set i0 up
echo 1 > /proc/sys/net/ipv4/ip_forward
nsenter --net=/proc/$OUT/ns/net sh -c 'ip link set lo up; ip addr add 198.51.100.2/24 dev o1; ip link set o1 up; ip route add default via 198.51.100.1'
nsenter --net=/proc/$IN/ns/net sh -c 'ip link set lo up; ip link set i1 up
  for a in 10.20.1.10 10.20.1.99 10.20.3.21; do ip addr add $a/16 dev i1; done
  ip route add default via 10.20.0.1'
nsenter --net=/proc/$IN/ns/net "$PY" "$LISTEN" 443 445 9999 & L1=$!
"$PY" "$LISTEN" 22 & L2=$!
nft -f "$RULES"
sleep 0.5
for case in 10.20.1.10:443 10.20.1.10:9999 10.20.1.99:443 10.20.3.21:445 10.20.3.21:443 198.51.100.1:22; do
  if nsenter --net=/proc/$OUT/ns/net "$PY" "$CONNECT" ${case%:*} ${case#*:}; then echo "$case open"; else echo "$case blocked"; fi
done
kill $OUT $IN $L1 $L2 2>/dev/null || true
'''

LISTEN = '''import socket, sys, threading, time
for p in sys.argv[1:]:
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", int(p))); s.listen()
    threading.Thread(target=lambda s=s: [s.accept()[0].close() for _ in iter(int, 1)], daemon=True).start()
time.sleep(30)
'''

CONNECT = '''import socket, sys
s = socket.socket(); s.settimeout(1.5)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
except OSError:
    sys.exit(1)
'''


def _netns_ok():
    if not (shutil.which("unshare") and shutil.which("nft") and shutil.which("ip")
            and shutil.which("nsenter")):
        return False
    return subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"],
                          capture_output=True).returncode == 0


@pytest.mark.skipif(not _netns_ok(), reason="needs unprivileged network namespaces and nft")
def test_packets_through_the_firewall(site, tmp_path):
    _merge(site, "--firewall", str(site / "policies" / "fw" / "fw1.yml"))
    out = _compile(site)
    (tmp_path / "listen.py").write_text(LISTEN)
    (tmp_path / "connect.py").write_text(CONNECT)
    (tmp_path / "netns.sh").write_text(NETNS)
    env = dict(os.environ, PY=sys.executable, LISTEN=str(tmp_path / "listen.py"),
               CONNECT=str(tmp_path / "connect.py"), RULES=str(out / "fw1.nft"))
    r = subprocess.run(["unshare", "-rn", "bash", str(tmp_path / "netns.sh")],
                       capture_output=True, text=True, env=env, timeout=60)
    got = dict(ln.split() for ln in r.stdout.splitlines() if ln.count(" ") == 1)
    assert got == {
        "10.20.1.10:443": "open",      # web1 HTTPS, allowed in DMZ
        "10.20.1.10:9999": "blocked",  # unmatched to a known host: DMZ's log-drop terminal
        "10.20.1.99:443": "blocked",   # an address in DMZ no host owns: ghost drop
        "10.20.3.21:445": "open",      # ws1 SMB: CLIENTS allows it, DMZ's chain stays out of it
        "10.20.3.21:443": "blocked",   # CLIENTS' terminal, not DMZ's allow for web1
        "198.51.100.1:22": "open",     # the firewall's own input: SSH from ADMINS
    }, r.stdout + r.stderr
