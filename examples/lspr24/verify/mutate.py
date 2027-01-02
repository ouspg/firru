"""Mutants of LSPR24 (zone, host) pairs for cross-checking exact.py against Batfish.

Writes an LSPR24-shaped tree (zones/<variant>/includes/<zone>.yml, policies/<variant>/
<host>.yml, def -> the real definitions) in which every zone file holds one
host and carries one mutation, of the zone or of the host policy. A variant
holds at most one mutant per zone, so device names stay unique.

usage: python mutate.py LSPR24_DIR OUT_DIR N SEED
"""

import glob
import json
import os
import random
import sys

import yaml

src, out, n, seed = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
rng = random.Random(seed)


def input_filter(doc):
    for f in doc["filters"]:
        for opts in f["header"]["targets"].values():
            words = str(opts).split()
            if "input" in words or "in" in words:
                return f
    raise ValueError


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


pairs = []
for variant, zpath, z in zone_files(src):
    for host in z["metadata"]["hosts"]:
        pairs.append((variant, zpath, host))


def accepts(terms):
    return [i for i, t in enumerate(terms)
            if t.get("action", "accept") == "accept" and not t["name"].endswith("log-accept-ANY")]


def mutate(kind, zf, hf, host):
    """Apply one mutation in place; return a description or None if n/a."""
    zt, ht = zf["terms"], hf["terms"]
    mine = [i for i in accepts(zt)
            if host in str(zt[i].get("destination-address", ""))
            or zt[i].get("destination-address") is None]
    if kind == "zone-delete" and mine:
        i = rng.choice(mine); return f"zone: delete {zt.pop(i)['name']}"
    if kind == "host-delete" and accepts(ht):
        i = rng.choice(accepts(ht)); return f"host: delete {ht.pop(i)['name']}"
    if kind == "zone-flip" and mine:
        i = rng.choice(mine); zt[i]["action"] = "deny"; return f"zone: deny {zt[i]['name']}"
    if kind == "zone-widen":
        c = [i for i in mine if zt[i].get("source-address") not in (None, "ANY")]
        if c:
            i = rng.choice(c); zt[i].pop("source-address")
            return f"zone: source ANY on {zt[i]['name']}"
    if kind == "host-widen":
        c = [i for i in accepts(ht) if ht[i].get("source-address") not in (None, "ANY")]
        if c:
            i = rng.choice(c); ht[i].pop("source-address")
            return f"host: source ANY on {ht[i]['name']}"
    if kind == "zone-insert":
        # service tokens: aerleon's cisco target drops a bare numeric port
        port, proto = rng.choice(SVC)
        zt.insert(0, {"name": f"mut-allow-{proto}-{port}", "protocol": proto,
                      "destination-port": port, "action": "accept"})
        return f"zone: insert allow {proto}/{port} to the whole zone"
    if kind == "host-insert":
        port, _ = rng.choice([x for x in SVC if x[1] == "tcp"])
        ht.insert(0, {"name": f"mut-allow-tcp-{port}", "protocol": "tcp",
                      "destination-port": port, "source-address": "ANY",
                      "action": "accept"})
        return f"host: insert allow tcp/{port} from ANY"
    return None


SVC = [("SSH", "tcp"), ("HTTPS", "tcp"), ("POSTGRES", "tcp"), ("DNS-UDP", "udp"), ("NTP", "udp")]
KINDS = ["zone-delete", "host-delete", "zone-flip", "zone-widen", "host-widen",
         "zone-insert", "host-insert"]
os.makedirs(out, exist_ok=True)
os.symlink(os.path.abspath(os.path.join(src, "def")), os.path.join(out, "def"))
log = {}
made, vno, used = 0, 0, set()
while made < n:
    variant, zpath, host = rng.choice(pairs)
    zdoc = yaml.safe_load(open(zpath))
    zone = zdoc["metadata"]["zone"]
    if (vno, zone) in used:
        vno += 1
        continue
    hdoc = yaml.safe_load(open(os.path.join(src, "policies", variant, f"{host}.yml")))
    kind = KINDS[made % len(KINDS)]
    what = mutate(kind, zone_ingress(zdoc), input_filter(hdoc), host)
    if what is None:
        continue
    zdoc["metadata"]["hosts"] = [host]
    mv = f"m{vno:02d}"
    for sub, name, doc in (("zones", zone, zdoc), ("policies", host, hdoc)):
        d = os.path.join(out, sub, mv, "includes") if sub == "zones" else os.path.join(out, sub, mv)
        os.makedirs(d, exist_ok=True)
        yaml.safe_dump(doc, open(os.path.join(d, f"{name}.yml"), "w"), sort_keys=False)
    used.add((vno, zone))
    log[f"{mv}/{zone}/{host}"] = {"from": variant, "kind": kind, "what": what}
    made += 1
json.dump(log, open(os.path.join(out, "mutants.json"), "w"), indent=1)
print(f"{made} mutants in {vno + 1} variants")
