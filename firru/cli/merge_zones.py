#!/usr/bin/env python3
"""
merge-zones — Merge per-host aerleon YAMLs into policy for the central
firewall between the zones.

Usage:
    firru merge-zones \\
        --hosts  'policies/pol/*.yml' \\
        --defs   def \\
        --outdir zones \\
        --firewall policies/fw/fw1.yml \\
        --terminal log-accept

Each host YAML must have:
    metadata:
      host: hostname
      zone: NET_DMZ        # must match a network object in defs

Output, under --outdir (an aclgen base directory):
  includes/<ZONE>.yml   the zone's transit policy: an ingress filter (traffic
                        to the zone) and, when hosts restrict egress, an egress
                        filter (traffic from it), on the nftables forward hook
  includes/<FW>.yml     --firewall: the firewall's own host policy (input,
                        output), as synthesized from its loot
  pol/<NAME>.yml        what aclgen compiles: includes every file above, so
                        the firewall gets one ruleset (NAME: --name, else the
                        firewall's host token, else "firewall")

One ruleset, because every Aerleon nftables policy lands in the same table
with chains named after its terms: two compiled files loaded on one firewall
merge their chains. On the forward hook every chain sees every packet, so each
zone's chains decide only for the zone: the chain policy is accept, the
ghost-host drop and the terminal name the zone's addresses, and term names
carry the zone. Traffic between two zones passes both, the destination's
ingress and the source's egress.

Terminal rule modes (--terminal):
  log-accept  Initial deployment: accept + log everything unmatched.
              Use until the explicit rules cover all legitimate traffic.
  log-drop    Rules settled: drop + log unmatched traffic.
              Use to catch false positives before going silent.
  drop        Confident: silent drop. Use when the log has been quiet.

Rule ordering in a zone's ingress filter:
  1. Allow terms  — merged from host policies (external sources only)
  2. Deny terms   — ports open on hosts but intra-zone-only; explicit so the
                    terminal rule is unambiguous about what it's catching
  3. Ghost-host   — drops traffic to zone addresses no host in the inventory
                    owns (rogue hosts, newly deployed, unmanaged), whatever
                    the stage
  4. Terminal     — log-accept / log-drop / drop, for the zone's addresses

Logic:
  - Intra-zone source terms are skipped (host firewall handles them); the
    corresponding port gets an explicit deny so centralized FW won't pass it
  - Terms with identical (proto, port, source) across hosts are merged into one
  - Terms with same (proto, port) but differing sources emit a policy warning
  - Placeholder egress (allow-ANY only) is skipped with a note
  - Real egress restrictions are included with a warning to review
"""

import argparse
import collections
import glob
import ipaddress
import os
import sys
import yaml
from aerleon.lib import naming

from firru.policy import DIR_OUT, filter_directions
from firru.stance import terminal_term
from firru.tokens import normalize_token


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_yaml(path):
    with open(path) as f:
        return yaml.safe_load(f)


def resolve_nets(name, defs):
    """Return flat list of address objects, or None for ANY."""
    if name is None or name in ("ANY", "ANY_V4", "ANY_V6"):
        return None
    names = name if isinstance(name, list) else [name]
    addrs = []
    for n in names:
        addrs.extend(defs.GetNetAddr(n))
    if not addrs:
        raise ValueError(f"Unknown or empty network object: {name!r}")
    return addrs


def nets_to_networks(addrs):
    return [ipaddress.ip_network(str(a), strict=False) for a in addrs]


_LINK_LOCAL_V4  = ipaddress.ip_network("169.254.0.0/16")
_LINK_LOCAL_V6  = ipaddress.ip_network("fe80::/10")
_MULTICAST_V4   = ipaddress.ip_network("224.0.0.0/4")
_MULTICAST_V6   = ipaddress.ip_network("ff00::/8")


def is_link_local_or_multicast(nets):
    """True if all addresses are link-local or multicast (never cross zone boundaries)."""
    for addr in nets:
        net = ipaddress.ip_network(str(addr), strict=False)
        if net.version == 4:
            if not (net.subnet_of(_LINK_LOCAL_V4) or net.subnet_of(_MULTICAST_V4)):
                return False
        else:
            if not (net.subnet_of(_LINK_LOCAL_V6) or net.subnet_of(_MULTICAST_V6)):
                return False
    return True


def is_loopback_term(term, defs, field="source-address"):
    """
    True if a term's addresses are loopback, so it is host-local.

    Matched on the resolved addresses rather than on the token being spelled
    LOOPBACK, so a differently-named token or a literal 127.0.0.0/8 is caught
    too. Synthesis decides the same question the same way (a loopback bind is
    not a policy subject), and the two stages should not disagree because one
    of them matches a name.
    """
    name = term.get(field)
    if name == "LOOPBACK":
        return True
    if not name or isinstance(name, list):
        return False
    try:
        addrs = resolve_nets(name, defs)
    except ValueError:
        return False
    if not addrs:
        return False
    # resolve_nets returns Aerleon address objects; convert as the link-local
    # test does rather than assuming they carry ipaddress's predicates.
    return all(n.is_loopback for n in nets_to_networks(addrs))


def is_intrazone(src_nets, zone_networks):
    """True if every source address is contained within the zone networks."""
    for src in src_nets:
        src_net = ipaddress.ip_network(str(src), strict=False)
        same_version = [z for z in zone_networks if z.version == src_net.version]
        if not same_version:
            return False  # no zone net of this version → treat as external
        if not any(src_net.subnet_of(z) for z in same_version):
            return False
    return True


def zone_networks(zone_name, defs):
    nets = defs.GetNetAddr(zone_name)
    if not nets:
        raise ValueError(f"Zone network object not found: {zone_name!r}")
    return nets_to_networks(nets)


def is_placeholder_egress(terms):
    """True if egress filter is just allow-ANY with no real policy."""
    real = [t for t in terms if t.get("action", "accept").lower() not in ("drop", "deny")]
    return len(real) == 1 and real[0].get("source-address") is None and \
           real[0].get("destination-port") is None and \
           real[0].get("protocol") is None


# ---------------------------------------------------------------------------
# Term key for merging/linting
# ---------------------------------------------------------------------------

def term_key(term):
    port = term.get("destination-port")
    if isinstance(port, list):
        # A hand-edited list can mix service tokens and bare numbers.
        port = tuple(sorted(port, key=str))
    return (
        term.get("protocol"),
        port,
    )


# ---------------------------------------------------------------------------
# Per-host term collection
# ---------------------------------------------------------------------------

def collect_terms(host, zone_name, z_nets, filters, defs):
    """
    Returns:
        ingress_terms:   list of (term_dict, host) — terms with external sources
        intrazone_terms: list of (term_dict, host) — terms where all sources are
                         intra-zone (host FW handles them; emit explicit deny at
                         zone FW so terminal rule is unambiguous)
        egress_terms:    list of (term_dict, host) — real egress terms (not allow-ANY)
    """
    ingress = []
    intrazone = []
    egress = []

    for f in filters:
        # Read every target, not just nftables, and match the direction as a
        # word: the windows spelling is a bare "out" (firru.policy).
        is_output = DIR_OUT in filter_directions(f)
        terms = f.get("terms", [])

        if is_output:
            if not is_placeholder_egress(terms):
                open_end = any(
                    t.get("action", "accept").lower() not in ("deny", "drop", "reject")
                    and not any(t.get(k) for k in
                                ("protocol", "destination-port", "source-port",
                                 "source-address", "destination-address"))
                    for t in terms)
                if open_end:
                    print(f"  note: {host} egress has real terms but still ends "
                          f"open (allow-ANY); the zone terminal now decides what "
                          f"the host left undecided", file=sys.stderr)
                for term in terms:
                    action = term.get("action", "accept").lower()
                    if action in ("drop", "deny", "reject"):
                        continue
                    if is_loopback_term(term, defs, "destination-address") \
                            or is_loopback_term(term, defs):
                        continue
                    if term.get("protocol") in ("icmp", "icmpv6"):
                        continue
                    # Skip the allow-ANY fallback placeholder
                    if (term.get("destination-port") is None and
                            term.get("destination-address") is None and
                            term.get("protocol") is None):
                        continue
                    # Skip intrazone egress — host FW handles it
                    dst_name = term.get("destination-address")
                    if dst_name and dst_name not in ("ANY", "ANY_V4", "ANY_V6"):
                        try:
                            dst_nets = resolve_nets(dst_name, defs)
                            if dst_nets and is_intrazone(dst_nets, z_nets):
                                continue
                            if dst_nets and is_link_local_or_multicast(dst_nets):
                                continue
                        except ValueError:
                            pass
                    egress.append((dict(term), host))
            continue

        for term in terms:
            action = term.get("action", "accept").lower()
            if action in ("drop", "deny", "reject"):
                continue

            src_name = term.get("source-address")

            # Loopback and INTERNAL-suffixed tokens are host-local. A central
            # firewall never sees loopback traffic, so such a term must not
            # reach the merged policy at all.
            if is_loopback_term(term, defs):
                continue
            src_names = src_name if isinstance(src_name, list) else [src_name]
            if src_name and all('INTERNAL' in s for s in src_names):
                intrazone.append((dict(term), host))
                continue

            if src_name is None or src_name in ("ANY", "ANY_V4", "ANY_V6"):
                ingress.append((dict(term), host))
                continue

            try:
                src_nets = resolve_nets(src_name, defs)
            except ValueError as e:
                print(f"  Warning [{host}]: {e} — skipping term {term.get('name')!r}",
                      file=sys.stderr)
                continue

            if src_nets and is_link_local_or_multicast(src_nets):
                # Link-local/multicast never crosses zone boundaries — skip entirely
                continue

            if src_nets and is_intrazone(src_nets, z_nets):
                # Host FW handles intra-zone; record for explicit deny at zone FW
                intrazone.append((dict(term), host))
                continue

            ingress.append((dict(term), host))

    return ingress, intrazone, egress


# ---------------------------------------------------------------------------
# Merge + lint
# ---------------------------------------------------------------------------

def _zone_group_candidates(zone_name, defs):
    """
    Return zone-prefixed group tokens from defs, sorted smallest-first
    (fewest resolved addresses = tightest group).
    """
    candidates = []
    prefix = zone_name + "_"
    try:
        all_net_names = list(defs.networks.keys())
    except AttributeError:
        return []
    for token in all_net_names:
        if not token.startswith(prefix):
            continue
        try:
            addrs = defs.GetNetAddr(token)
        except Exception:
            continue
        if addrs:
            candidates.append((len(addrs), token, addrs))
    candidates.sort()
    return candidates


def collapse_destination(hosts, zone_name, all_zone_hosts, defs=None, threshold=0.8):
    """
    Replace destination-address with the smallest zone group token that covers
    all observed hosts.  Falls back to explicit host list if no group fits.

    Returns (destination_str, comment_or_None).
    """
    if defs is not None:
        # Resolve each host token to its addresses for IP-based matching
        host_addrs = set()
        for h in hosts:
            try:
                host_addrs.update(str(a) for a in defs.GetNetAddr(normalize_token(h)))
            except Exception:
                pass

        # Build reverse map: address string -> token, using only single-host
        # tokens (those resolving to a single address) so we get host names
        # rather than group names in the "also covers" note.
        addr_to_token = {}
        try:
            for net_token in defs.networks.keys():
                if not net_token.startswith(zone_name + "_"):
                    continue
                try:
                    addrs = defs.GetNetAddr(net_token)
                    if len(addrs) == 1:
                        addr_to_token[str(addrs[0])] = net_token
                except Exception:
                    pass
        except AttributeError:
            pass

        for _, token, group_addrs in _zone_group_candidates(zone_name, defs):
            group_addr_strs = {str(a) for a in group_addrs}
            if not host_addrs.issubset(group_addr_strs):
                continue
            extra_addrs = group_addr_strs - host_addrs
            if not extra_addrs:
                return token, None
            if len(host_addrs) / len(group_addr_strs) >= threshold:
                # Map extra IPs to tokens, excluding the group token itself
                extra_tokens = sorted(dict.fromkeys(
                    addr_to_token.get(a, a) for a in sorted(extra_addrs)
                ))
                return token, f"also covers: {', '.join(extra_tokens[:6])}"
            continue

    # Fallback: explicit union of the contributing hosts. Never the bare
    # zone subnet — that would also cover ghost addresses that the ordered
    # drop-ghost-hosts term is meant to catch (the SSH-to-ghost over-allow).
    return " ".join(normalize_token(h) for h in sorted(hosts)), None


def _dedup_names(terms):
    """Append -2, -3, ... to any duplicate term names within a list."""
    seen = collections.Counter(t["name"] for t in terms)
    dupes = {name for name, count in seen.items() if count > 1}
    counts = collections.defaultdict(int)
    for t in terms:
        name = t["name"]
        if name in dupes:
            counts[name] += 1
            t["name"] = f"{name}-{counts[name]}"
    return terms


def merge_terms(host_terms_list, zone_name, all_zone_hosts=None, defs=None):
    """
    host_terms_list: list of (term_dict, host_name)

    Returns:
        merged_terms: list of term dicts (with destination-address set)
        warnings:     list of warning strings for policy inconsistencies
    """
    groups = collections.defaultdict(lambda: collections.defaultdict(list))

    for term, host in host_terms_list:
        key = term_key(term)
        src = term.get("source-address")  # None = ANY
        src_key = tuple(sorted(src)) if isinstance(src, list) else src
        groups[key][src_key].append((term, host))

    merged = []
    warnings = []

    for key, src_map in groups.items():
        proto, port = key
        # A port can carry more than one source across the zone (management
        # ports restricted to MGMT_HOSTS on most hosts, opened wider on a few
        # workstations). That is worth a warning, but it is NOT a reason to
        # stop merging: each *distinct* source still collapses to one term, and
        # only a source no other host shares stays per-host. Disambiguate names
        # by source when the port has several, so the shared terms do not clash.
        multi = len(src_map) > 1
        if multi:
            src_summary = {
                (src if src else "ANY"): sorted(normalize_token(h) for _, h in entries)
                for src, entries in src_map.items()
            }
            warnings.append(
                f"Policy inconsistency in {zone_name} for "
                f"proto={proto or 'any'} port={port or 'any'}:\n" +
                "\n".join(f"    {src}: {hosts}" for src, hosts in src_summary.items()) +
                "\n  Consider whether all hosts should use the same source restriction."
            )
        # specific sources before ANY-ish ones, deterministic regardless of type
        for src_key, entries in sorted(
                src_map.items(),
                key=lambda x: (x[0] is None or x[0] in ("ANY", "ANY_V4", "ANY_V6"),
                               str(x[0]))):
            merged.append(_merge_source_group(
                proto, port, entries, zone_name, all_zone_hosts, defs,
                name_with_source=multi))

    return _dedup_names(merged), warnings


def _source_label(src):
    """A filename-safe token for a source, for disambiguating merged names."""
    if src is None:
        return "ANY"
    if isinstance(src, (list, tuple)):
        return "-".join(str(t) for t in src)
    return str(src)


def _merge_source_group(proto, port, entries, zone_name, all_zone_hosts, defs,
                        name_with_source=False):
    """Collapse the hosts that share one source at one (proto, port) into a
    single zone term. A source only one host uses stays that host's own term —
    there is nothing to merge it with."""
    hosts = [h for _, h in entries]
    base_term = dict(entries[0][0])
    if len(hosts) == 1:
        base_term["destination-address"] = normalize_token(hosts[0])
        base_term["name"] = f"{normalize_token(hosts[0])}-{base_term['name']}"
    else:
        dst, also = collapse_destination(hosts, zone_name, all_zone_hosts or [], defs=defs)
        base_term["destination-address"] = dst
        label = f"allow-{proto or 'any'}-{port or 'any'}"
        if name_with_source:
            label = f"{label}-from-{_source_label(base_term.get('source-address'))}"
        base_term["name"] = f"{label}-shared"
        if also:
            base_term["comment"] = also
    base_term.pop("source-interface", None)
    return base_term


def merge_egress_terms(egress_terms_list, zone_name, all_zone_hosts, defs=None):
    """
    Merge per-host egress terms into zone-level egress terms.
    Groups by (proto, port, destination-address); collapses source-address
    (originating hosts) using collapse_destination.

    Returns list of merged term dicts.
    """
    groups = collections.defaultdict(list)

    for term, host in egress_terms_list:
        dst_key = term.get("destination-address")
        dst_key = tuple(sorted(dst_key)) if isinstance(dst_key, list) else dst_key
        key = (term.get("protocol"), term.get("destination-port"), dst_key)
        groups[key].append((term, host))

    merged = []
    for (proto, port, dst_key), entries in groups.items():
        hosts = [h for _, h in entries]
        base_term = dict(entries[0][0])

        src, also = collapse_destination(hosts, zone_name, all_zone_hosts, defs=defs)
        base_term["source-address"] = src
        if also:
            base_term["comment"] = also

        label = port or proto or "any"
        if len(hosts) == 1:
            base_term["name"] = f"{normalize_token(hosts[0])}-egress-{label}"
        else:
            base_term["name"] = f"egress-{label}-shared"

        base_term.pop("source-interface", None)
        merged.append(base_term)

    return _dedup_names(merged)


def build_explicit_denies(intrazone_terms):
    """
    Build deny terms for ports that are open on hosts but have no legitimate
    external traffic (all observed sources were intra-zone).  Emitting these
    explicitly means the terminal rule only fires for genuinely unknown traffic,
    which is what makes the log-accept → log-drop → drop progression safe.
    """
    groups = collections.defaultdict(set)   # (proto, port) -> set of hosts
    names  = {}                              # (proto, port) -> first term name seen

    for term, host in intrazone_terms:
        key = term_key(term)
        groups[key].add(host)
        names.setdefault(key, term.get("name", ""))

    denies = []
    # Ports are service tokens or, hand-edited, bare numbers: sort as text so
    # a zone holding both does not compare str with int.
    for (proto, port), hosts in sorted(groups.items(),
                                       key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        sorted_hosts = sorted(hosts)
        dst = (" ".join(normalize_token(h) for h in sorted_hosts)
               if len(sorted_hosts) > 1
               else normalize_token(sorted_hosts[0]))
        entry = {
            "name":                f"deny-ext-{proto or 'any'}-{port or 'any'}",
            "action":              "deny",
            "destination-address": dst,
            "comment":             (
                "intra-zone only — port is open on host(s) but no legitimate "
                "external traffic observed; host firewall handles intra-zone access"
            ),
        }
        if proto:
            entry["protocol"] = proto
        if port:
            entry["destination-port"] = port
        denies.append(entry)

    return denies


def build_ghost_host_drop(zone_name, hosts=()):
    """
    Deny for the zone's addresses that no host in the inventory owns.
    Prevents ghost/rogue/newly-deployed hosts from inheriting implicit access by
    virtue of being in the zone subnet. The inventory's own hosts are excluded:
    their unmatched traffic is the terminal's, which follows the stage. Without
    the exclusion this term dropped it at every stage, log-accept included.
    """
    term = {
        "name":                "drop-ghost-hosts",
        "action":              "deny",
        "destination-address": zone_name,
        "comment": (
            f"Ghost host catch-all: drops traffic to addresses in {zone_name} that "
            "no host policy covers. Every legitimate host should appear in "
            "policies/pol/."
        ),
    }
    if hosts:
        term["destination-exclude"] = " ".join(normalize_token(h) for h in sorted(hosts))
    return term


def build_terminal_rule(mode):
    """
    mode: 'log-accept' | 'log-drop' | 'drop'

    log-accept  Initial deployment.  Log everything unmatched so you can see
                what would have been dropped.  Promote to log-drop once the
                explicit rules cover all legitimate traffic.
    log-drop    Rules settled.  Drop + log so false positives surface before
                going silent.  Promote to drop when the log is quiet.
    drop        Confident.  Silent drop.

    The stages are defined in firru.stance, which `firru stance` reads back.
    """
    return terminal_term(mode)


# ---------------------------------------------------------------------------
# Build per-zone output
# ---------------------------------------------------------------------------

def _has_addresses(token, defs):
    for tok in dict.fromkeys((token, normalize_token(token))):
        try:
            if defs.GetNetAddr(tok):
                return True
        except Exception:
            pass
    return False


def build_zones(host_yamls, defs):
    zones = collections.defaultdict(
        lambda: {"ingress": [], "intrazone": [], "egress": [], "hosts": set()}
    )

    for path in sorted(host_yamls):
        doc = load_yaml(path)
        meta = doc.get("metadata", {})
        host = meta.get("host")
        zone_name = meta.get("zone")

        # The file is named by the host's inventory token, which is unique;
        # metadata.host is the collector's label, which need not be.
        stem = os.path.splitext(os.path.basename(path))[0]
        if _has_addresses(stem, defs):
            host = stem

        if not host or not zone_name:
            print(f"Skipping {path}: missing metadata.host or metadata.zone",
                  file=sys.stderr)
            continue
        # A zone policy names its hosts as destinations, and a token the
        # definitions do not have would not compile. Leaving the host out
        # says so; inventing an address for it would not.
        if not _has_addresses(host, defs):
            print(f"Skipping {path}: no addresses for {host!r} in the definitions, "
                  f"so zone {zone_name} cannot name it", file=sys.stderr)
            continue

        try:
            z_nets = zone_networks(zone_name, defs)
        except ValueError as e:
            print(f"Skipping {path}: {e}", file=sys.stderr)
            continue

        ingress, intrazone, egress = collect_terms(
            host, zone_name, z_nets, doc.get("filters", []), defs
        )

        zones[zone_name]["hosts"].add(host)
        zones[zone_name]["ingress"].extend(ingress)
        zones[zone_name]["intrazone"].extend(intrazone)
        zones[zone_name]["egress"].extend(egress)

    return zones


def dump_zone_yaml(doc, stream):
    """Write a zone policy, each term's note as a `#` line above the term.

    The notes are for whoever reviews the zone file. As a term `comment:`,
    aclgen would compile them into the ruleset, where anyone who can list it
    reads them (and nftables refuses one over 128 characters).
    """
    from ruamel.yaml import YAML
    from ruamel.yaml.comments import CommentedMap, CommentedSeq

    def convert(obj):
        if isinstance(obj, dict):
            m = CommentedMap()
            for k, v in obj.items():
                if k != "comment":
                    m[k] = convert(v)
            if obj.get("comment") and "action" in obj:
                m.yaml_set_start_comment(str(obj["comment"]))
            elif obj.get("comment"):
                m["comment"] = obj["comment"]
            return m
        if isinstance(obj, (list, tuple)):
            return CommentedSeq(convert(v) for v in obj)
        return obj

    y = YAML()
    y.default_flow_style = False
    y.representer.ignore_aliases = lambda data: True
    y.indent(mapping=2, sequence=2, offset=0)
    y.width = 4096
    y.dump(convert(doc), stream)


#: A zone filter's header: transit traffic, and a chain policy of accept so
#: the chain decides only what its zone-scoped terms say (see the module doc).
#: Aerleon reads the default action as the literal word ACCEPT.
FORWARD_HEADER = "mixed forward ACCEPT noverbose"


def _prefixed(terms, prefix):
    """The terms with `prefix-` on each name: chains are named after terms,
    and every file the firewall loads shares one table."""
    return [dict(t, name=f"{prefix}-{t['name']}") for t in terms]


def emit_zone_yaml(zone_name, data, terminal="log-accept", target="nftables", defs=None):
    if target != "nftables":
        raise ValueError(f"merge-zones writes nftables forward policy; "
                         f"target {target!r} is not supported")
    merged_terms, warnings = merge_terms(data["ingress"], zone_name, data["hosts"], defs=defs)

    if warnings:
        print(f"\n{'='*60}", file=sys.stderr)
        print(f"Policy warnings for zone {zone_name}:", file=sys.stderr)
        for w in warnings:
            print(f"  {w}", file=sys.stderr)
        print(f"{'='*60}\n", file=sys.stderr)

    explicit_denies = build_explicit_denies(data["intrazone"])
    ghost_drop      = build_ghost_host_drop(zone_name, data["hosts"])
    terminal_rule   = dict(build_terminal_rule(terminal), **{"destination-address": zone_name})
    ingress_terms   = merged_terms + explicit_denies + [ghost_drop, terminal_rule]

    filters = [
        {
            "header": {"targets": {target: FORWARD_HEADER}},
            "terms":  _prefixed(ingress_terms, zone_name),
        }
    ]

    egress_terms = merge_egress_terms(data["egress"], zone_name, data["hosts"], defs=defs)
    if egress_terms:
        # The egress terminal follows --terminal, exactly like ingress. It used
        # to be a hardcoded deny-ANY, which contradicted the log-accept
        # progression: a host still in the observe stage (log-accept terms, an
        # open end) would have its unmatched egress silently dropped at the
        # zone edge — the breakage log-accept exists to prevent, enforced one
        # layer up where the host cannot see it.
        eg_terminal = dict(build_terminal_rule(terminal), **{"source-address": zone_name})
        eg_terminal["name"] += "-egress"
        egress_terms.append(eg_terminal)
        filters.append({
            "header": {"targets": {target: FORWARD_HEADER}},
            "terms":  _prefixed(egress_terms, zone_name),
        })

    return {
        "metadata": {
            "host":  zone_name,
            "zone":  zone_name,
            "hosts": sorted(data["hosts"]),
        },
        "filters": filters,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def firewall_include(path, defs=None):
    """The firewall's own host policy, as a filter list for the include: its
    nftables filters (input, output) with term names prefixed by the host, so
    they cannot share a chain with a zone's. The host token is the file name,
    as for every host policy."""
    doc = load_yaml(path)
    host = normalize_token(os.path.splitext(os.path.basename(path))[0])
    filters = []
    for f in doc.get("filters") or []:
        opts = (f.get("header", {}).get("targets") or {}).get("nftables")
        if opts is None:
            continue
        filters.append({"header": {"targets": {"nftables": opts}},
                        "terms": _prefixed(f.get("terms") or [], host)})
    if not filters:
        raise ValueError(f"{path}: no nftables filter to take the firewall's own policy from")
    return host, filters


def write_include(path, metadata, filters):
    """An include-only policy: aclgen compiles it only through pol/<NAME>.yml."""
    with open(path, "w") as f:
        dump_zone_yaml({"metadata": metadata, "filters_include_only": filters}, f)


def _base_dir(outdir):
    """--outdir is the aclgen base directory. An older call named its pol/
    directory (zones/pol); take the parent rather than nest pol/pol."""
    outdir = os.path.normpath(outdir)
    if os.path.basename(outdir) == "pol":
        parent = os.path.dirname(outdir) or "."
        print(f"note: --outdir names a pol/ directory; writing to {parent}/ "
              f"(includes/ and pol/)", file=sys.stderr)
        return parent
    return outdir


def main():
    parser = argparse.ArgumentParser(
        description="Merge per-host aerleon YAMLs into policy for the central firewall."
    )
    parser.add_argument("--hosts",    required=True,
                        help="Glob pattern for host policy YAMLs, e.g. 'policies/pol/*.yml'")
    parser.add_argument("--defs",     default="def",
                        help="Aerleon definitions directory (default: def)")
    parser.add_argument("--outdir",   default="zones",
                        help="aclgen base directory to write includes/ and pol/ under "
                             "(default: zones)")
    parser.add_argument("--firewall", default=None, metavar="POLICY",
                        help="The firewall's own host policy (input, output); "
                             "included in the ruleset beside the zones")
    parser.add_argument("--name",     default=None,
                        help="Name of the compiled policy, pol/NAME.yml (default: the "
                             "--firewall host token, else 'firewall')")
    parser.add_argument("--target",   default="nftables", choices=["nftables"],
                        help="Aerleon target platform; the forward hook is nftables' "
                             "(default: nftables)")
    parser.add_argument("--terminal", default="log-accept",
                        choices=["log-accept", "log-drop", "drop"],
                        help=(
                            "Terminal catch-all rule mode (default: log-accept). "
                            "log-accept: initial deployment, accept+log unmatched. "
                            "log-drop: rules settled, drop+log to catch false positives. "
                            "drop: confident, silent drop."
                        ))
    args = parser.parse_args()

    host_yamls = glob.glob(args.hosts)
    if args.firewall:
        # The firewall is not a member of a zone it filters for.
        fw_real = os.path.realpath(args.firewall)
        host_yamls = [h for h in host_yamls if os.path.realpath(h) != fw_real]
    if not host_yamls:
        print(f"No files matched: {args.hosts}", file=sys.stderr)
        sys.exit(1)

    defs = naming.Naming(args.defs)
    base = _base_dir(args.outdir)
    inc_dir, pol_dir = os.path.join(base, "includes"), os.path.join(base, "pol")
    os.makedirs(inc_dir, exist_ok=True)
    os.makedirs(pol_dir, exist_ok=True)

    if not args.firewall:
        print("note: no --firewall policy: the ruleset filters transit only, and "
              "the firewall's own traffic is left to whatever else it loads "
              "(a second compiled policy would share this one's table)",
              file=sys.stderr)
    zones = build_zones(host_yamls, defs)
    includes = []

    for zone_name, data in sorted(zones.items()):
        out = emit_zone_yaml(zone_name, data, terminal=args.terminal, target=args.target, defs=defs)
        outpath = os.path.join(inc_dir, f"{zone_name}.yml")
        write_include(outpath, out["metadata"], out["filters"])
        includes.append(f"includes/{zone_name}.yml")
        ghost = f"{zone_name}-drop-ghost-hosts"
        allow_count = sum(
            1 for t in out["filters"][0]["terms"]
            if t.get("action", "accept").lower() not in ("drop", "deny")
            and t.get("logging") is None  # exclude terminal log-accept
        )
        deny_count = sum(
            1 for t in out["filters"][0]["terms"]
            if t.get("action", "accept").lower() in ("drop", "deny")
            and t.get("name") != ghost
            and t.get("logging") is None
        )
        print(
            f"Written {outpath} "
            f"({allow_count} allow, {deny_count} intra-zone deny, "
            f"ghost-drop, {args.terminal} terminal — "
            f"{len(data['hosts'])} hosts)"
        )

    name = args.name
    if args.firewall:
        try:
            fw_host, fw_filters = firewall_include(args.firewall, defs)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            sys.exit(1)
        outpath = os.path.join(inc_dir, f"{fw_host}.yml")
        write_include(outpath, {"host": fw_host, "firewall": True}, fw_filters)
        includes.append(f"includes/{fw_host}.yml")
        name = name or fw_host
        print(f"Written {outpath} (the firewall's own policy, "
              f"{len(fw_filters)} filter(s))")
    name = name or "firewall"

    master = os.path.join(pol_dir, f"{name}.yml")
    with open(master, "w") as f:
        dump_zone_yaml({"filters": [{"include": i} for i in includes]}, f)
    print(f"Written {master}: includes {len(includes)} file(s); compile with "
          f"aclgen --base_directory {base}")


if __name__ == "__main__":
    main()
