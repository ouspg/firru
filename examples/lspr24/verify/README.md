# Verifying the zone merge

`firru merge-zones` turns per-host policies into transit policy for the
central firewall, one include file per zone (`zones/<variant>/includes/`).
These scripts check each zone's ingress filter, for every zone and every host in it,
that the two layers agree on traffic from outside the zone:

- **completeness**: whatever the host policy admits, the zone policy admits,
  so the central layer never drops what the host was written to accept;
- **soundness**: the zone policy admits nothing more, unless the admitting
  term's `also covers` comment declares the destination.

Traffic from inside the zone never crosses the central firewall, and loopback,
link-local and multicast sources never cross any, so they are outside both.
The committed zones end in `<zone>-log-accept-ANY` (the first stage of the
progression), which admits everything; the checks read that terminal as a
deny, which is what `--terminal drop` emits. The ghost-host drop excludes the
zone's own hosts, so traffic to a host reaches that terminal either way.

Everything reads the committed `policies/` and `zones/`, so none of it needs
the dataset download.

## Two checkers

| | `exact.py` | `check.py` (Batfish) |
| --- | --- | --- |
| Families | IPv4 and IPv6 | IPv4 only |
| Method | one point per region of the header space | BDDs over the header space |
| Reads | the Aerleon YAML | Cisco ACLs rendered from it (`render.py`) |
| Needs | firru's venv | the Batfish container and `pybatfish` |

Both are exhaustive. Two first-match policies over prefixes, port ranges and
protocols cut the header space into finitely many regions that both treat
uniformly, so `exact.py` evaluates one point per region; Batfish reaches the
same answer with BDDs. Batfish evaluates IPv4 filters only: an IPv6 ACL parses
without a warning but is never evaluated, and a differential query over two
IPv6 ACLs that differ reports no difference. So IPv6 rests on `exact.py`, and
`exact.py` is cross-checked against Batfish on IPv4.

Windows hosts are evaluated with Windows Defender Firewall's precedence (a
matching block rule beats any allow, whatever the order) as well as first
match; on these policies the two never disagree, so the Cisco rendering does
not misread them.

## Running

```sh
make verify-merge                 # exact.py, IPv4 and IPv6 -> reports/verify/exact.txt

# Batfish: start its container, and use a venv that has pybatfish
podman run -d --name batfish -p 9996:9996 -p 9997:9997 docker.io/batfish/allinone
python3 -m venv ~/bf && ~/bf/bin/pip install pybatfish
make verify-merge-batfish PYBATFISH=~/bf/bin/python   # -> reports/verify/batfish.txt
make verify-merge-mutants PYBATFISH=~/bf/bin/python   # -> reports/verify/mutants.txt
```

`verify-merge-mutants` is the check on the checkers. `mutate.py` makes 200
single-change mutants of real (zone, host) pairs: a zone or host term deleted,
widened to any source, or flipped to deny, or a new allow inserted. Both
checkers run on them, and `agree.py` compares their verdicts pair by pair.

## Results

- All 225 (zone, host) pairs across the four variants are equivalent: IPv4 by
  both checkers, IPv6 by `exact.py`. Hosts with no IPv6 address are reported
  as such.
- On the mutants the two checkers agree on every IPv4 verdict, including
  which way each difference runs.
- Two hosts are in no zone: `merge-zones` leaves out a host the inventory gives
  no addresses, and says so.

## Pitfalls found on the way

- Aerleon's Cisco target renders a bare numeric `destination-port` (`443`
  rather than a service token) as a rule with no port at all. firru always
  emits service tokens, so its policies are unaffected; the mutants use tokens
  for the same reason.
- Cisco caps term names at 62 characters, so `render.py` renames terms `t<n>`
  and keeps the originals in its `headers.json`.
