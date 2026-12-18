# LSPR24 case study

firru end to end on a public dataset: real listening sockets and real traffic
in, reviewable firewall policy out, and the gap between what the hosts were
set up to serve and what the network actually did with them.

The data is the Locked Shields Partner Run 2024 release,
[10.5281/zenodo.14900873](https://doi.org/10.5281/zenodo.14900873), CC0: a
flow capture of one blue team's network (~20.2M flows, 2024-03-01..07, with
the asset name of each end) and the Wazuh archive of the same hosts. Neither
file is vendored. Everything derived from them is committed, so the results
below can be read without the 7 GB download; `make all` regenerates all of it.

What it shows:

- **Policy against practice.** On 54 of the 55 hosts whose running policy
  can be reconstructed from traffic, SSH admitted more than the sources the
  traffic shows administering the hosts (the 55th, siem-server, never answered
  SSH at all), and 48 had services nobody used.
- **Host state splits what traffic cannot.** The capture names no blocked
  connection. Joined to the hosts' listening tables, 35,499 unanswered IPv4
  flows turn out to be to ports that *were* listening: the enforcement axis.
- **Synthesis on real loot.** 59 hosts, 1,000 sockets, each policy term named by
  a definition with a source, and every port nothing names noted rather than
  opened.
- **The zone merge, verified.** Every zone policy admits, from outside the
  zone, exactly what its host policies do: checked exhaustively in IPv4 and
  IPv6, and by Batfish in IPv4.
- **Block-early.** 191 of the red team's 243 admitted tuples reached a
  service the organisers also reach, which has to stay up, and no variant
  refuses those. Limiting management to the administrators refuses 10% of
  the red team's tuples at 4-6% of clean traffic. Removing the services
  nobody used overnight raises that to 21%, at 11% of clean.

And what it cannot show, stated where it matters below: no deployed
configuration is in the data, the Windows listeners are filled in from
baselines rather than measured, and most clients are unnamed addresses that no
policy can narrow to.

## Run it

Besides firru's own requirements (see its README), `make` and `curl`, and
about 9 GB of disk: 7.8 GB of dataset, the flow store and the outputs.

```sh
git clone https://github.com/ouspg/firru && cd firru
pip install .
cd examples/lspr24
make fetch                # the two dataset files from the record, 7.8 GB
make verify-inputs        # the publisher's MD5s, pinned in INPUTS.md5
make all                  # about a minute
make ladder               # the block-early counterfactual
make enforced-diff        # the synthesized policy against what the network did
make hourly               # d2, an hour at a time, against the night-tightened policy
```

`make all` is these steps, each a firru command or a script here:

```sh
cp <firru>/def/{services,windows-services,cloud-native,base-networks}.yml def/
python3 defs_from_expoid.py --parquet data/lspr24_v2.parquet --out def/ \
    --green-label Label_src=2                       # inventory, from the dataset
ossec-to-loot data/ossec-archive-host-logs.json --output loot-ossec/   # real loot
resolve-identity --loot loot-ossec/ --defs def/ --assert identity-assertions.yml
python lspr24_to_flows.py data/lspr24_v2.parquet --store data/flows   # 20M flows, ~20 s
python3 assumptions.py --loot loot-ossec/ --defs def/ --assumptions assumptions.yml \
    --out loot-assumed/ --flows data/flows/ --window night   # all assumed, checked
suggest-services --input loot-assumed/ --defs def/ --yaml def/services-observed.yml
firru synth --input loot-assumed/ --defs def/ --meta def/host_metadata.json \
    --output policies/r1-synthesized/
firru propose policies/r1-synthesized --defs def/ -o yaml \
    --window night --outdir policies/r2-tightened      # flows: firru.toml's store
python3 flows_to_enforced.py ... --out policies/r3-apparent/
make block-early    # r2 minus the terms `firru diff --zero-evidence` finds unused
firru merge-zones --hosts 'policies/<variant>/*.yml' --defs def/ --outdir zones/<variant>
```

| directory | what it holds |
| --- | --- |
| `site/` | `policy.py`, who may administer a host, and `heuristics.py`, what holds by definition; firru commands run here find both |
| `loot-ossec/` | the measured loot, as the archive has it |
| `loot-assumed/` | the same with `assumptions.yml` applied: what the policies are built from |
| `policies/r1-synthesized/` | from the sockets: 629 ingress service terms over 59 hosts |
| `policies/r2-tightened/` | sources narrowed against the night window: 54 terms, each with `# was:`; a term nothing matched says `log-drop candidate`. What the narrowing would deny is `firru diff` with `--flows` |
| `policies/r3-apparent/` | INFERRED from traffic: the policy that appears to have been running |
| `policies/r4-block-early/` | r2 with every service the night window never saw removed: 266 of 629 terms, on 50 hosts: every host taking every zero-evidence `rm` its diff proposes, which is exactly the set r2 marks `log-drop candidate` (`verify/r4_marks.py`). ws5-m365, whose address is withheld because the capture does not cover it (`no_flow_data` in `assumptions.yml`), has no evidence either way and keeps its terms |
| `reports/` | precomputed reports, so the results read without the dataset: `hourly/`, one host's d2 an hour at a time (`make hourly`); `check/`, the night-trained policy against d2's first hour (`make check-live`) |
| `proposals/` | the edits as firru commands, each line with its reason, so a reader sees what was proposed and what was declined: `tighten.sh`, r1 into r2, with the pinned edits commented out (`make tighten`); `block-early/`, the `firru rm` lines that turn r2 into r4, one script per host, a scored term's commented out (`make block-early`) |
| `zones/<variant>/` | each variant merged per network for a central firewall: `includes/<zone>.yml` per zone, `pol/firewall.yml` includes them |

Every policy and zone file compiles with Aerleon against `def/`. Files are
named by inventory token (`dc1_int_beg_05_berylia_org.yml`) rather than the
collector's label, because the label is not unique: this archive has a `DC1`
and a `dc1` that are domain controllers in two different zones.

## What it shows

### The policy against what the network did

There is no deployed configuration in the data, but its effect on traffic is.
`flows_to_enforced.py` renders that as a policy: for each service the loot
confirms was listening, which sources got an answer. `make enforced-diff`
compares it with the synthesized one. One host of the 55 it can be built for:

```
alert-system:
  widened (1) — grants new peers, REVIEW:
    ! allow-tcp-SSH            tcp/22                 source [BGP_5_GT, MGMT_HOSTS] -> ANY
  removed (3) — no longer observed, advisory (scoring vetoes):
    - allow-tcp-REDIS          tcp/6379
    - allow-tcp-TCP_5001       tcp/5001
    - allow-tcp-TCP_5002       tcp/5002
```

All 95 widened terms are management: SSH on 54 hosts, RDP on 17 (and udp/3389
on 4), VNC on 10, WinRM on 8 and ADWS on 2, each answering sources other than the hosts'
administrators (the green-team hosts and MGMT_HOSTS). Whatever the blue
team ran, it did not restrict administrative access anywhere the capture can
see. The 48 hosts with removed terms are the block-early bet stated per host:
services synthesis has to decide about that no client used.

It is inference, not a recovered configuration: a drop, a host that was down,
an application refusing above the transport and one-sided capture all leave
the same trace. Two guards keep the worst of that out, and the second exists
because the first version got it wrong: a deny needs a refused source, and the
host must have answered on some other port in the same window. Without the
second, the three `fiveg-ue` simulators read as SSH-filtered when they
answered nothing at all. With both, **no inferred deny survives**: every
listening service that was tried answered somebody.

### Host state splits what traffic cannot

LSPR24's `Conn_state` names no blocked connection: `S0` and `REJ` occur zero
times in 20.2M rows, and its IPv6 TCP rows, which carry no flags, could not
show them. What the capture does show is that 38.5% of flows got
nothing back. Joined to the listening tables, that splits in two:

| inbound TCP | family | flows | no reply |
| --- | --- | --- | --- |
| to a port with **no listener** | IPv4 | 1,220,362 | 228,219 (18.7%) |
| | IPv6 | 1,386,236 | 252,612 (18.2%) |
| to a port the loot confirms was **listening** | IPv4 | 1,187,692 | **35,499 (3.0%)** |
| | IPv6 | 418,754 | 43,701 (10.4%) |

Without the loot, the unanswered flows are one pile. With it, 35,499 IPv4 flows
are *something was listening and still did not answer*: the enforcement axis,
recovered from host state the dataset was never asked for. The rate is stable
across the exercise windows (2.9% d1, 3.4% night, 2.8% d2). They stay
candidates rather than denials: no rule can be named as the cause. The IPv6
rows are reported but not relied on: they carry no TCP header (see the limits
below), and their no-reply share rises from 8.0% to 12.1% over the same
windows. `make listening-split` reproduces the table from the measured loot.

### Synthesis on real loot

The Wazuh archive carries the rootcheck `netstat listening ports` check, a
host's whole listening table on every scan, with process names on most of it.
`ossec-to-loot` reads it into 59 hosts and 1,000 sockets: 50 Linux hosts from
netstat, and 8 Windows hosts and one unknown from syscollector, whose 35
observed sockets `assumptions.py` fills in to the stock install of each host's
role (301 listeners, each flagged `inferred`; see the assumptions).
netstat writes a dual-stack socket and an IPv6-only one the same way, so 98
of the sockets are the IPv4 half of an IPv6 wildcard with no IPv4 entry of
its own. 49 of those answered IPv4 in the capture, one was tried and never
answered, and the other 48 saw no IPv4 traffic.

`def/` starts from firru's stock definitions, where every entry cites its
source, so terms carry names like `K8S-KUBELET`, `NODE-EXPORTER`,
`METALLB-MEMBERLIST` and `DNP3` rather than numbers. Where two names claim a
port (Docker Swarm and MetalLB on 7946), the listening process decides. What
nothing names, `suggest-services` writes to `def/services-observed.yml`: 57
ports. Eighteen get a name (nine tokens) from evidence that holds beyond
these hosts: Exchange's internal ports from the stock Exchange baselines, and
Connected Devices Platform from firru's curated table. The other 39 are
`TCP_<port>` or `UDP_<port>`, with the process and host as the only evidence. Another 49 it leaves unnamed on purpose
and lists why: 28 bind only to loopback, so no term could ever match them, and
21 are in the host's dynamic range, where a port is a client socket the
snapshot caught. A tightened
Kubernetes worker reads:

```yaml
# [auto] 377 flows total | 377 hits: k8s-worker02_beg_05_berylia_org (100.97.5.32) | via: NODE-EXPORTER/tcp/9100
      - name: allow-tcp-NODE-EXPORTER
        protocol: tcp
        destination-port: NODE-EXPORTER
        action: accept
        source-address: k8s-worker02_beg_05_berylia_org  # was: ANY_V6
```

### Tightening, and why most terms keep ANY

Tightening narrowed 48 of the 629 ingress terms, onto the green-team hosts,
the cluster members and the zone groups the inventory defines, and six pinned
terms gained a checker their source lacked. It never narrows away a source
`site/` declares for the service, such as a zone's management entry point or
its own hosts for NetBIOS: 79 terms keep one the night never showed. 371
terms kept `ANY`. The night showed 179 of them no client at all, so they are
log-drop candidates, and 71 are pinned because the site scores the port. The
other 121 kept it, and that is the right answer rather than a failure: their clients are the
exercise's simulated internet, addresses with no asset behind them. An
address resolves to nothing, so the term stays open; minting a token per
address would only look tighter, since the address is a different host next
week.

The durable name for an external peer is a name, not an address. LSPR24
cannot demonstrate that: its flow table carries no DNS payload, and the only
naming material in the record is a few hundred SNI and HTTP host headers in
`eve.log`.

### The next day, an hour at a time

The flows are one store of the whole dataset (`make flows`: 20M flows, 0.4 GB,
written in about 20 seconds), and each command reads the window it is given,
by the names in `firru.toml`. Tightening above is `firru propose --window
night`. The same store answers the question before a deploy: what would the
tightened policy have done to traffic it was not tightened on?

`make hourly` asks it of five hosts, for each hour of d2 (`hourly.py`, which
is `firru diff --flows` once an hour), and ends with who was cut in most hours.
The results are in [`reports/hourly/`](reports/hourly/). Each host shows a
different kind of miss:

| host | cut on d2 | mostly |
| --- | --- | --- |
| dc1 (Windows DC) | 21 flows, 3 peers | the other DC, dc2, on LDAP over UDP in 6 of 10 hours |
| salt-master | nothing | its salt ports are scored: the organisers use them by day |
| k8s-worker01 | 155 flows, 1 peer | the cluster's own control plane, on the kubelet, in 7 of 10 hours |
| gas-hmi (OT) | nothing | its web ports are scored, and keep their source |
| www | nothing | its web ports are scored, and stay open to ANY |

The night is quiet in a way the day is not: it shows the services' own
clients, and not the second domain controller's replication, a control
plane's periodic calls, or the salt minions. What the organisers reach is
scored and pinned (the assumptions table), so it is not among the cuts.
Before scoring was assumed, tightening narrowed www's web ports to the
checker and cut 5,707 flows from 51 peers, its users, and salt-master's
4505, which the organisers reach every hour of both days and never at night,
lost them and its minions. Daytime administration is not among the cuts
either: SSH from MGMT_HOSTS and the entry points is declared, so tightening
keeps it whatever the night shows. A peer cut in most hours is the window's gap, not noise, and `firru
diff -o sh` comments out a narrowing it contradicts instead of emitting it.

### The check before a deploy

`make check-live` asks the question to ask before deploying: what would each
host's policy, trained on the night window, refuse of the first live hour,
08:00-09:00 on d2? It is `firru check`, which reads the whole policy
rather than a change to it, so it also reports traffic to a port no term
covers. The hourly diffs above cannot show that: they compare two policies,
and a port neither has a term for is in neither. The results are in
[`reports/check/`](reports/check/):

| host | refused, 08:00-09:00 | mostly |
| --- | --- | --- |
| dc1 (Windows DC) | 896 flows, 17 sources | dynamic RPC from the other DC and 14 domain hosts, and the organisers' `tcp/134` from the DMZ, a port no term covers |
| k8s-worker01 | 274 flows, 3 sources | the cluster's own traffic: 10249 and IP-in-IP between the nodes, and high ports from the control plane |
| www | nothing | its web ports are scored and stay open to ANY |
| salt-master | 34 flows, 2 sources | the organisers on 9999, which no term covers, and on 4505 over IPv6 |
| gas-hmi (OT) | 41 flows, 2 sources | dynamic RPC from an unnamed host in its subnet and from salt-master |

Each line is a decision for the reviewer before the policy is deployed: a
term or a source to add, or a connection the policy is right to refuse.

salt-master's 4505 is a disagreement between the two sources. The loot has
salt-master bound to `0.0.0.0` only, so synthesis wrote `ANY_V4`, yet the
organisers' check reaches 4505 over IPv6 and is answered. Either the listener
changed after the snapshot or the snapshot missed it; the night cannot say,
because the organisers reach 4505 only by day. The check is what shows it.

dc1's dynamic RPC is the first kind. A domain member reaches a DC's endpoint
mapper and is then handed a port from the dynamic range, which no snapshot of
listening sockets holds, so the loot gives synthesis nothing to write a term
from. A site states it as a rule instead (`dynamic_rules` in its
`site/heuristics.py`, `firru.site_profile`): the DC's dynamic range, from the
domain's members. This example does not, because the capture does not say
who the members are. The beg DCs' Kerberos and LDAP clients are the
workstations, mail and the other DC, but also owncloud, which uses both, and
lemonldapng and k8s-worker02, which bind over LDAP alone. Which of those are
joined to the domain is a site's to state, and the check shows what leaving it
unstated costs.

owncloud's LDAP to dc1 is the plainest case of what a training window is.
owncloud asks dc1 over LDAP 664 times on d1 and 176 times on d2, and dc1
answers 659 of the 849. It never asks at night, so a policy trained on the
night has no owncloud in it. Unpinned, the first live hour refused a client
that is there every working day. The organisers reach dc1's LDAP too, so it
is scored and keeps its source, and owncloud gets through. A service the
organisers never touch has no such protection.

### Block-early

`make ladder` scores the four committed variants, by first match, against what
the network answered on the second execution day: the (host, port, source)
tuples of inbound TCP to a port the host's loot lists as listening, 243 from
red-team hosts and 1,285 from everyone else. 191 of the 243, and 690 of the
clean ones, reached a service the site scores (`site/scored.yml`, an
assumption derived from the flows; see the assumptions table).

```
                       attacker denied          clean denied     on scored (attacker, clean)
r1-synthesized             25 ( 10.3%)           71 (  5.5%)      0, 5
r2-tightened               26 ( 10.7%)           48 (  3.7%)      0, 2
r3-apparent                 3 (  1.2%)            4 (  0.3%)      0, 0
r4-block-early             52 ( 21.4%)          142 ( 11.1%)      0, 2
```

R3 is built from what was answered, so it should refuse next to nothing, and
it does: that row checks the scoring itself.

The red team came in through scored services, and no variant refuses any of
it. Those services have to stay up for the organisers, and their users are
not in the data to restrict them to. What does refuse red-team traffic is
management. Synthesis limits SSH, RDP, VNC and WinRM to the administrators,
and the red team's 23 SSH tuples are refused in every variant but R3. The
cost is the clean management traffic from anyone else: in R1, 31 SSH, 18
VNC, 7 RDP and 7 WinRM and ADWS tuples. Tightening adds the management
sources the night showed, which takes clean SSH refusals from 31 to 11, so
R2 refuses fewer clean tuples than R1.

Otherwise, tightening adds almost nothing once scored services are pinned.
Unpinned, it narrowed fourteen web services (owncloud, nextcloud, news and
the rest) to the one client they had overnight, the checker. That refused
89% of the red team's tuples and 31% of clean traffic: everyone but the
checker, on services that exist to be used. Pinned, the term is never
narrowed, and its comment still lists who answered and what tightening would
have set.

R4 adds the services nobody used overnight. It refuses 52 red-team tuples,
most of them the SSH ones and 18 to port 5000, which nothing scores. It also
refuses 94 clean tuples more than R2, on services the night did not see.
Some of that is management: 26 of the 266 terms it removes give RDP, VNC,
WinRM or SSH to the administrators the policy names, who did not come by
overnight. Keeping those 26 spares 24 clean tuples and refuses no fewer of
the red team's. Who manages a host says who may reach it, not that the
service must stay; only scoring says that, so block-early takes the bet on
them too.

The attacker column counts only traffic whose peer is a red-team host, the
`Label` definition below. Once the red team works from a compromised internal
host, that host's traffic is labelled clean. Lateral movement inside
the zones is therefore in the clean column, not the attacker one, and this
counterfactual cannot score it.

### The zone merge, verified

`make verify-merge` checks every zone policy in `zones/` against each of its
host policies: for traffic from outside the zone, the zone admits exactly
what the host does. It is exhaustive, IPv4 and IPv6, and Batfish confirms the
IPv4 half (`make verify-merge-batfish`). All 225 (zone, host) pairs across the
four variants are equivalent; [`verify/README.md`](verify/README.md) has the
method, the cross-check on mutated policies, and the results in
[`reports/verify/`](reports/verify/).

## Assumptions, and why each holds

Everything here is derived from the two dataset files, except what the
hand-written files say. Two of them hold what the data leaves open, each
entry with its source and reasoning: `identity-assertions.yml` (which loot
file is which host, where the data does not settle it) and `assumptions.yml`
(everything else). `assumptions.py` is the only code that turns the second
into data, and it leaves the measured loot alone: `loot-ossec/` is what the
archive says, `loot-assumed/` is that with the assumptions applied, and the
policies are built from the latter.

The other hand-written files are configuration and add no facts.
`site/policy.py` says who may administer a host. It names the green team
that the dataset labels and the two sources that `assumptions.yml` defines,
where a real site would write its own decision. `site/heuristics.py` holds what
is true by definition, and `def/services-site.yml` names the one service that
is this site's own.

| assumption | where | why it holds |
| --- | --- | --- |
| The overnight window is the learning window | `night` in `firru.toml`, read with `--window night` | Red is not scheduled overnight, so the choice does not depend on the dataset's `Label`. It is not literally clean: 863 of its 9.4M flows involve a red-team peer, none reaching a named internal host. |
| Which inventory host each loot file is | `identity-assertions.yml`; `via` in `def/host_metadata.json` | 51 of 59 bind by unique name and 6 by the loot's own address; 2 are asserted, each with its evidence. |
| Each host's dynamic port range | `dynamic_ranges` in `assumptions.yml`; `metadata.ephemeral_source` in the loot | The archive records none. The OS defaults are what every stock install in firru-os-baselines has (102 Linux runs; 19 of 20 Windows runs). `mail` is an Exchange server, and Exchange moves TCP to 6005-64325, as the stock Exchange install shows. |
| The Windows services syscollector never saw change | `windows` in `assumptions.yml`; `inferred` and `inferred_from` on each filled-in listener | Each Windows host is the stock install of its role (DC, CA, Exchange member, domain workstation) plus the layers its traffic shows (OpenSSH, RDP, WinRM), each measured on its own. A listener the stock install bound to its own lab address is bound to the host's addresses instead, both families, since the baseline's addresses say nothing about this network. `assumptions.py --flows` checks it: every port that answered overnight is explained except one: `tcp/134` on both domain controllers, which the green-team checker opens about once a minute (Zeek `RSTO`: the handshake completed, then the checker reset it). Something listened there that neither the loot nor any baseline knows; it is left unexplained rather than assumed, so the policies deny it and tighten's would-block report shows it. |
| The blue team's own management sources | `mgmt_hosts` in `assumptions.yml`, MGMT_HOSTS in `def/networks.yml` | Of the 28 sources answered on SSH or RDP overnight, 25 are the green team, which the inventory names; the interior ones reach 26 hosts each on both, administration as well as scoring. The other three: the DMZ firewall's own address (administration through its NAT) and two exterior addresses. Over all windows 173 internal sources reached SSH or RDP: users and lateral movement inside the zones, not management. |
| Each subnet's management entry point | `zone_mgmt` in `assumptions.yml`; `<ZONE>_MGMT`, or `<ZONE>_<n>_MGMT` where a zone has several, in `def/networks.yml` | The top address of each internal subnet opens SSH, RDP and VNC to the hosts in that subnet and nowhere else, on both days and never at night: 64,159 answered flows from nine addresses, all labelled blue team. No asset is named at any of them, so the data shows that they carry management, not who operates them. |
| siem-server's address | `addresses` and `segments` in `assumptions.yml`; `siem-server` and `BT_INFRA` in `def/networks.yml` | Every flow in the dataset to tcp/1514 and 1515, from all 117 hosts that run an agent, goes to 100.100.108.30, and siem-server is the Wazuh manager by its own record. The /32 joins the zone its identity assertion names (`core`). Its /24 has no asset record and does not follow the estate's numbering, so it is a network token of its own (`BT_INFRA`) and no zone claims it. |
| Addresses left out | `no_flow_data` in `assumptions.yml` | ws5-m365 reports 100.100.5.15, but the capture shows no flow to or from it, nor any destination in its /24. Given the address, propose would read the gap as unused services; without it, the host has no evidence either way. |
| Who may administer a host | `site/policy.py` | The administrators the traffic shows, per zone: SSH, RDP, VNC and WinRM from the zone's green-team hosts, the management entry point of the host's own subnet and MGMT_HOSTS. A site writes this as a decision; here it is assumed, from the two rows above. |
| What holds by definition | `site/heuristics.py` | NetBIOS and WS-Discovery come from the zone's own hosts, since neither has a reason to cross a zone; SSDP is denied and mDNS and LLMNR stay link-local, as in firru's shipped file. |
| Who the green team is | `<ZONE>_GT` in `def/networks.yml` | The dataset labels organiser traffic (`Label_src=2`). Used to *name* those hosts, and through them what the site scores (below); never to score a policy. |
| What the site scores | `scored` in `assumptions.yml`; `site/scored.yml`, read by `site/policy.py` | Every port a green-team host got an answer from on d1 or at night, less the management services `site/policy.py` names: 194 on 99 hosts. Which organiser connections are checks is not recorded, so all are assumed to be. propose never narrows these: ANY stays ANY, a restricted term adds the sources the night shows, and the comment lists who answered. |
| This site's own services | `def/services-site.yml` | One: Keycloak's cluster transport on udp/46655, seen on the keycloak host and nowhere else. |
| Ports nobody named | `def/services-observed.yml` | Named by a stock-install baseline or firru's curated table where one covers the port; otherwise `TCP_<port>`, with the process and host as the evidence, so the claim is visibly weaker than a registry name. |

The `Label` column is used for nothing else. It is exactly `(Label_src == 1
or Label_dst == 1)`, *the peer is a red-team host*, not any behaviour, so an
allow-list learned from non-red traffic "catches" all red traffic by
construction. The ladder uses it only to say which admitted tuples were the
attacker's.

## What it cannot show

- **No deployed configuration.** R3 is reconstructed from traffic, so what was
  meant cannot be compared with what was deployed. That needs an exercise where
  the policy tree, the deployment and the capture are held together; LSPR24
  shows the gap rather than closing it.
- **Windows loot is filled in, not measured.** The netstat check is a Unix
  rootcheck; Windows sockets come only from syscollector's `dbsync_ports`, a
  stream of changes, so the 8 Windows hosts carry 35 observed sockets between
  them. Their policies rest on the baseline fill above. It is checked against
  the traffic, but a stock install plus layers is still a model of the host,
  and its versions are the baselines' (Server 2022 Standard for Datacenter,
  Windows 11 Pro for Windows 10 and 11 Enterprise N).
- **One team.** The release is one team's network, so nothing here generalizes
  across teams.
- **One day of loot.** The archive covers 2024-03-07, about 15 hours; flows
  span the week, so loot and flows overlap on one day.
- **One-sided slices of long connections.** The dataset cuts long-lived TCP
  sessions into short records. Where the capture point sees only one direction
  of a path, as appears to be the case here, those records carry no reply and
  are recorded as not answered. The Wazuh agents show it most: 304,169 of
  their records to siem-server are mid-connection (`OTH`), most with no packet
  back, so propose's comments read `[never answered]` for whole zones, while
  every one of the 117 agents is answered on other records. In these comments,
  "never answered" means no reply was seen, not that one was refused.
- **No TCP header on IPv6.** All 2.41M IPv6 TCP rows have every TCP flag at
  zero and a window of 0: the CICFlowMeter that built the dataset does not
  parse the TCP header on its IPv6 path. Such a row cannot show a handshake or
  a refusal, so `lspr24_to_flows.py` records one as answered only when more
  than one packet came back, and otherwise as unknown, never as refused.

## The inventory

The object model is read out of the dataset's own asset identifiers
(`Expoid_src`/`Expoid_dst`) by `defs_from_expoid.py`: 147 assets in 19 zones,
with short-name aliases where a first label is unambiguous. An address with no
asset behind it stays unnamed on purpose.

**Zones are subnets.** Each internal subnet has its own management entry point,
and every management flow from one reaches a host in its own /24 and no other
(`zone_mgmt` in `assumptions.yml`). So a /24 is a network of its own. The asset
names group hosts more coarsely: `int.beg` holds 10.5.12, 10.5.19 and 10.5.22.
A zone is therefore the named zone where it has one subnet (`baf_int`), and the
named zone with the subnet's third octet where it has several (`beg_int_12`).
The data shows that `int.beg` has three subnets, not what each one is for.

A host with addresses in more than one subnet routes between them: a boundary
device, in no zone. There are nine: the three zone firewalls, `rtu`, and the
5G core (amf, smf, the two UPFs, webui). Each keeps a host policy of its own,
its own input rules, and is where a zone's policy would be enforced, so
`merge-zones` leaves it out of every zone. A subnet whose every member is a
boundary device is a transit network and no zone either: 10.5.16, 10.5.18,
100.99.5 and the firewalls' link networks. `fw2-baf` and `fw1-bgp` are
firewalls by name, but the capture shows each with one address, so they are
one-host zones on their link networks. A host reaching its own firewall
inside a zone meets the firewall's input rules, not the zone's.

| token | holds | use it? |
| --- | --- | --- |
| `beg_int_12` | the zone's address space, as prefixes | rarely |
| `BEG_INT_12_HOSTS` | the hosts that exist, `_WS` and `_GT` by reference | yes: this is what terms name |
| `BEG_INT_12_WS` | its workstations | by reference |
| `BEG_ALL_HOSTS` | every zone of a segment (`beg`) | for segment-wide rules |

The prefix token exists to be had: `merge-zones` asks whether a source falls
inside a zone, which a union of /32s cannot answer. A term sourced from it
would permit all 254 addresses of the subnet, of which 24 are hosts.

**Identity.** Name matching alone binds 51 of the 59 loot hosts. The other 8
are ambiguous rather than missing: `ns1` names a host in each of three zones,
`DC1` and `mail` in two. `resolve-identity` settles 6 of them from the Wazuh
record's `agent.ip` (`DC1` is `10.5.12.2`, the *beg* domain controller), and
`identity-assertions.yml` asks for prose for the other two, because an
assertion that does not carry its evidence reads as a guess a year later.
`siem-server` is the one worth reading: it reports itself as Wazuh agent 000,
the manager, which carries no `agent.ip`, and its sockets say the same
(`wazuh-remoted` on 1514, `wazuh-authd` on 1515). It has no asset record
because it is blue-team infrastructure, not part of the estate, so it gets a
host policy but no zone: `merge-zones` leaves out a host the definitions
cannot address, and says so.

