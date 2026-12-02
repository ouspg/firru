"""Do exact.py and Batfish agree on the mutants?

Compares, for every mutated (zone, host) pair, the set of difference kinds
each checker found in IPv4 (completeness, soundness, both or neither), and
prints the agreement and every disagreement.

usage: python agree.py MUTANT_TREE RENDERED_DIR
       (MUTANT_TREE from mutate.py; RENDERED_DIR holds results.json from
       check.py and exact.json from exact.py)
"""

import collections
import json
import os
import sys

tree, out = sys.argv[1], sys.argv[2]
batfish = json.load(open(os.path.join(out, "results.json")))
exact = json.load(open(os.path.join(out, "exact.json")))
mutants = json.load(open(os.path.join(tree, "mutants.json")))


def key(r):
    return (r["variant"], r["zone"], r["host"])


bk = {key(r): frozenset(d["kind"] for d in r.get("diffs", [])) for r in batfish}
xk = {key(r): frozenset(r["status"].split("+")) - {"equal", "no-addresses"}
      for r in exact if r["family"] == 4}
agree = sum(bk[k] == xk.get(k) for k in bk)
print(f"IPv4 verdicts agree on {agree} of {len(bk)} mutants")


def tally(d):
    return dict(sorted(collections.Counter("+".join(sorted(v)) or "equal"
                                           for v in d.values()).items()))


print("exact, IPv4:", tally(xk))
print("exact, IPv6:", dict(sorted(collections.Counter(
    r["status"] for r in exact if r["family"] == 6).items())))
for k in sorted(bk):
    if bk[k] != xk.get(k):
        print("DISAGREE", "/".join(k), mutants["/".join(k)],
              "batfish", sorted(bk[k]), "exact", sorted(xk.get(k, [])))
sys.exit(0 if agree == len(bk) else 1)
