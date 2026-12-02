"""Batfish differential check of merge-zones on the rendered LSPR24 snapshots.

For each (variant, zone, host) device, filter F in the zone snapshot is compared
with F in the host snapshot, over every IPv4 flow from outside the zone to the
host's addresses. Batfish searches the whole header space (BDDs) and returns an
example flow for each direction in which the two differ:

  zone DENY,  host PERMIT  -> completeness violation (central layer drops what
                              the host was written to accept)
  zone PERMIT, host DENY   -> soundness violation (central layer admits what
                              the host does not)

usage: python check.py OUT_DIR   (run with a venv that has pybatfish)
"""

import collections
import json
import logging
import os
import sys

from pybatfish.client.session import Session
from pybatfish.datamodel import HeaderConstraints

logging.disable(logging.WARNING)
out = sys.argv[1]
headers = json.load(open(os.path.join(out, "headers.json")))

bf = Session(host="localhost")
bf.set_network("lspr24-merge")
variants = sorted({h["variant"] for h in headers.values()})
for v in variants:
    for side in ("host", "zone"):
        bf.init_snapshot(os.path.join(out, "snaps", f"{v}-{side}"),
                         name=f"{v}-{side}", overwrite=True)

results = []
for dev, h in sorted(headers.items()):
    if not h["host_v4"]:
        results.append({"dev": dev, **h, "status": "no-ipv4"})
        continue
    # Loopback, link-local and multicast sources never cross a central
    # firewall; merge-zones drops terms naming them on purpose.
    unroutable = ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"]
    src = "0.0.0.0/0" + "".join(f" \\ {n}" for n in h["zone_v4"] + unroutable)
    hc = HeaderConstraints(srcIps=src, dstIps=",".join(h["host_v4"]))
    frame = bf.q.searchFilters(filters="F", nodes=f"/^{dev}$/", headers=hc).answer(
        snapshot=f"{h['variant']}-zone", reference_snapshot=f"{h['variant']}-host").frame()
    diffs = []
    for _, row in frame.iterrows():
        kind = ("completeness" if row.Snapshot_Action == "DENY" else "soundness")
        diffs.append({"kind": kind, "flow": str(row.Flow),
                      "zone_line": str(row.Snapshot_Line_Content),
                      "host_line": str(row.Reference_Line_Content)})
    results.append({"dev": dev, "variant": h["variant"], "zone": h["zone"],
                    "host": h["host"], "platform": h["platform"],
                    "status": "differs" if diffs else "equal", "diffs": diffs})

json.dump(results, open(os.path.join(out, "results.json"), "w"), indent=1)

tally = collections.Counter()
for r in results:
    kinds = {d["kind"] for d in r.get("diffs", [])}
    tally[(r["variant"], r["status"] if r["status"] != "differs"
           else "+".join(sorted(kinds)))] += 1
for v in variants:
    row = {k[1]: n for k, n in tally.items() if k[0] == v}
    print(v, dict(sorted(row.items())))
