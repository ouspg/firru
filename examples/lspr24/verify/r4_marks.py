#!/usr/bin/env python3
"""R4 is R2 without the terms R2 marks as log-drop candidates, and nothing else.

    python3 verify/r4_marks.py policies/r2-tightened policies/r4-block-early

`firru propose` marks a term `log-drop candidate` when the learn window
showed it no client. `make block-early` reaches its set from the flows
again, through `firru diff --zero-evidence`. The two are separate
computations of the same thing, so they must agree term for term, in order.
Exits 1 on any difference and lists it.
"""
import pathlib
import re
import sys

NAME = re.compile(r"^\s*- name:\s*(\S+)")


def terms(path):
    """(name, marked) for every term, in file order."""
    out, pending = [], False
    for line in pathlib.Path(path).read_text().splitlines():
        if "log-drop candidate" in line:
            pending = True
        m = NAME.match(line)
        if m:
            out.append((m.group(1), pending))
            pending = False
    return out


def main(r2_dir, r4_dir):
    bad, marked, dropped = [], 0, 0
    for r2 in sorted(pathlib.Path(r2_dir).glob("*.yml")):
        r4 = pathlib.Path(r4_dir) / r2.name
        if not r4.exists():
            bad.append(f"{r2.stem}: no R4 policy")
            continue
        want = [n for n, m in terms(r2) if not m]
        got = [n for n, _ in terms(r4)]
        marked += sum(m for _, m in terms(r2))
        dropped += len(terms(r2)) - len(got)
        if got != want:
            gone, kept = set(want) - set(got), set(got) - set(want)
            bad.append(f"{r2.stem}: dropped unmarked {sorted(gone)}, "
                       f"kept marked {sorted(kept)}")
    print(f"R2 marks {marked} terms; R4 drops {dropped}")
    for b in bad:
        print("  " + b)
    print("R4 == R2 minus its log-drop candidates" if not bad else f"{len(bad)} hosts differ")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
