"""Render LSPR24 host and zone ingress policies to Cisco extended ACLs for Batfish.

For every (variant, zone, host) it writes one device into two snapshots:
  snaps/<variant>-host/configs/<dev>.cfg  filter F = the host's input policy
  snaps/<variant>-zone/configs/<dev>.cfg  filter F = the zone's input policy
and headers.json with the source space (outside the zone), the host's IPv4
addresses, and each rendered term's original name.

The zone terminal log-accept-ANY is read as a deny (--terminal drop): with
log-accept every flow passes and soundness is vacuous. Terms excluded for a
host's own platform (platform-exclude) are dropped, as that platform's render
drops them. Cisco extended ACLs are IPv4; the IPv6 half is not checked here.
Terms are renamed t<n> because Cisco caps names at 62 characters.

usage: python render.py LSPR24_DIR OUT_DIR   (run with firru's venv: needs aerleon)
"""

import glob
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import yaml
from aerleon.lib import naming

src, out = sys.argv[1], sys.argv[2]
defs = naming.Naming(os.path.join(src, "def"))

KEEP = {"action", "protocol", "destination-port", "source-port",
        "source-address", "destination-address", "source-exclude",
        "destination-exclude"}


def input_filter(doc):
    for f in doc["filters"]:
        for tgt, opts in f["header"]["targets"].items():
            words = str(opts).split()
            if "input" in words or "in" in words:
                return tgt, f["terms"]
    raise ValueError("no input filter")


def zone_files(root):
    """merge-zones' zone includes, zones/<variant>/includes/<zone>.yml, without
    a firewall's own policy."""
    for zpath in sorted(glob.glob(os.path.join(root, "zones", "*", "includes", "*.yml"))):
        zdoc = yaml.safe_load(open(zpath))
        if not (zdoc.get("metadata") or {}).get("firewall"):
            yield os.path.basename(os.path.dirname(os.path.dirname(zpath))), zpath, zdoc


def zone_ingress(zdoc):
    """A zone's ingress filter: the first, on the forward hook (merge-zones)."""
    return zdoc["filters_include_only"][0]


def is_zone_terminal(t, zone):
    return t["name"] == f"{zone}-log-accept-ANY"


def clean(terms, platform):
    """(rendered terms named t<n>, {t<n>: original name})"""
    rendered, names = [], {}
    for t in terms:
        if platform in (t.get("platform-exclude") or []):
            continue
        name = f"t{len(rendered)}"
        names[name] = t["name"]
        r = {"name": name}
        r.update({k: v for k, v in t.items() if k in KEEP})
        rendered.append(r)
    return rendered, names


def v4(token):
    return [str(n.with_prefixlen) for n in defs.GetNetAddr(token) if n.version == 4]


if os.path.exists(out):
    shutil.rmtree(out)
pol_dir = os.path.join(out, "pol")
os.makedirs(pol_dir)
headers = {}

for variant, zpath, zdoc in zone_files(src):
    zone = zdoc["metadata"]["zone"]
    zterms = zone_ingress(zdoc)["terms"]
    zterms = [({"name": "terminal-deny (was log-accept-ANY)", "action": "deny"}
               if is_zone_terminal(t, zone) else t) for t in zterms]
    zterms, znames = clean(zterms, "nftables")
    for host in zdoc["metadata"]["hosts"]:
        hdoc = yaml.safe_load(open(os.path.join(src, "policies", variant, f"{host}.yml")))
        platform, hterms = input_filter(hdoc)
        hterms, hnames = clean(hterms, platform)
        dev = f"{variant}--{zone}--{host}".replace("_", "-").lower()
        for side, terms in (("host", hterms), ("zone", zterms)):
            d = os.path.join(pol_dir, f"{variant}-{side}")
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, f"{dev}.yaml"), "w") as fh:
                yaml.safe_dump({"filters": [{"header": {"targets": {"cisco": "F extended"}},
                                             "terms": terms}]}, fh, sort_keys=False)
        headers[dev] = {"variant": variant, "zone": zone, "host": host,
                        "platform": platform, "zone_v4": v4(zone), "host_v4": v4(host),
                        "host_terms": hnames, "zone_terms": znames}

for snapdir in sorted(os.listdir(pol_dir)):
    acl_out = os.path.join(out, "acl", snapdir)
    os.makedirs(acl_out)

    # Directory mode finds none of these files, so render one at a time.
    def render(path):
        return path, subprocess.run(
            [sys.executable, "-I", "-m", "aerleon", "--policy_file", path,
             "--base_directory", os.path.join(pol_dir, snapdir),
             "--definitions_directory", os.path.join(src, "def"),
             "--output_directory", acl_out],
            capture_output=True, text=True)

    files = sorted(glob.glob(os.path.join(pol_dir, snapdir, "*.yaml")))
    with ThreadPoolExecutor(max_workers=os.cpu_count()) as ex:
        for path, r in ex.map(render, files):
            if r.returncode:
                sys.exit(f"aerleon failed for {path}:\n{r.stderr[-3000:]}")
    cfg = os.path.join(out, "snaps", snapdir, "configs")
    os.makedirs(cfg)
    for acl in glob.glob(os.path.join(acl_out, "*.acl")):
        dev = os.path.splitext(os.path.basename(acl))[0]
        with open(os.path.join(cfg, f"{dev}.cfg"), "w") as fh:
            fh.write(f"hostname {dev}\n!\n" + open(acl).read())

json.dump(headers, open(os.path.join(out, "headers.json"), "w"), indent=1)
print(f"{len(headers)} (zone, host) pairs across "
      f"{len({h['variant'] for h in headers.values()})} variants -> {out}/snaps")
