# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The policy objects of a router: route-maps, prefix-lists, access-lists and
the lists of BGP (as-path, community and large-community lists), read from
the text of its daemon files and written as the modules mgmtd holds them
in: frr-route-map with its augments, frr-filter and frr-bgp-policy.

An object is its kind and key and the model data of its lines. The same
object in several files is one object when the data is equal. Every daemon
takes route-maps and lists from mgmtd: its file loses their text.
"""

import ipaddress
import os
import re

import classic
import oldformat

RMAP = "frr-route-map:lib"
FILTER = "frr-filter:lib"
BGP_POLICY = "frr-bgp-policy:bgp-policy"
BGP_RMAP = "frr-bgp-route-map:"
ZEBRA_RMAP = "frr-zebra-route-map:"
MODULES = {RMAP, FILTER, BGP_POLICY}

UNMAPPED = "a policy line the converter does not map yet"
NO_CLAUSE = "a clause the daemon of the file does not have (classic refuses the line)"
SHARED_SOURCE = (
    "route-map %s entry %d: match source-protocol from vtysh is the clause of "
    "bgpd and of zebra, and both bind the map: the model holds one daemon's clause"
)
SCHEMA_RANGE = "a value the schema does not hold: it takes %s"
DIFFERS = "%s %s is defined differently in %s and %s"
UNDEFINED = (
    "names %s %s that the router does not define "
    "(classic denies the routes, the model refuses the reference)"
)
NOT_APPLIED = "route-map %s entry %d: %s is not applied by a %s binding"
ORDER = (
    "%s: route-map %s entry %d: the model runs this set before %s, classic "
    "after it (the result depends on their order)"
)
# The order in which the model runs the set clauses of one attribute.
RANKS = {"CLEAR": 1, "REPLACE": 2, "ADD": 3}

_SEQ = r"(?: seq (\d+))?"
_ACT = r"(permit|deny)"


class Obj:
    def __init__(self, kind, key, data, path, lineno):
        self.kind = kind
        self.key = key
        self.data = data
        self.path = path
        self.lineno = lineno
        self.refs = []  # (kind, key) a clause names
        # (entry sequence, identity, line, lineno) of a route-map
        self.clauses = []
        # (entry sequence, identity or "call") -> the (kind, key) it names
        self.clause_refs = {}
        # the entries whose match source-protocol came from vtysh, which
        # gives it to bgpd and to zebra
        self.shared = set()

    def name(self, seq, identity, ref):
        """A clause of entry seq names ref, in place of what the clause of
        that identity named before."""
        old = self.clause_refs.pop((seq, identity), None)
        if old is not None:
            self.refs.remove(old)
        if ref is not None:
            self.clause_refs[(seq, identity)] = ref
            self.refs.append(ref)


class Read:
    """The policy of one file: objects by (kind, key), the line numbers they
    took, and the refused lines."""

    def __init__(self, path, bgp_lists=True, zebra_maps=()):
        self.path = path
        self.bgp_lists = bgp_lists
        # the route-maps zebra binds: given, and those of the file's lines
        self.zebra_maps = set(zebra_maps)
        self.objects = {}
        self.lines = set()
        self.refusals = []  # (lineno, text, reason)

    def _obj(self, kind, key, lineno, make):
        obj = self.objects.get((kind, key))
        if obj is None:
            obj = self.objects[(kind, key)] = Obj(kind, key, make(), self.path, lineno)
        return obj


def _entries(obj):
    return obj.data.setdefault("entry", [])


def _next_seq(obj, step=5):
    return max([e["sequence"] for e in _entries(obj)] + [0]) + step


def _cond(name, value):
    return {"condition": name, "rmap-match-condition": value}


def _set(name, value):
    return {"action": name, "rmap-set-action": value}


def _comm_list(name, how):
    data = {"comm-list-name": name}
    if how:
        data["comm-list-name-" + how.strip()] = True
    return data


# The kind of list a match or set clause of a BGP community names.
COMM_KINDS = {
    "community": "community-list",
    "large-community": "large-community-list",
    "extcommunity": "extended-community-list",
}

# match evpn route-type: the numbers classic takes for the names
EVPN_ROUTE_TYPES = {
    "1": "ead",
    "2": "macip",
    "3": "multicast",
    "4": "es",
    "5": "prefix",
}


def _is_ip(word, version):
    try:
        return ipaddress.ip_address(word).version == version
    except ValueError:
        return False


def _peer(m):
    """match peer and match src-peer: an address, local or an interface."""
    word, base = m[2], BGP_RMAP + m[1] + "-"
    if word == "local" and m[1] == "peer":
        value = {base + "local": True}
    elif _is_ip(word, 4):
        value = {base + "ipv4-address": word}
    elif _is_ip(word, 6):
        value = {base + "ipv6-address": word}
    else:
        value = {base + "interface": word}
    return _cond(BGP_RMAP + m[1], value)


def _next_hop(m):
    """match ip|ipv6 next-hop NAME: an access-list, or for IPv6 an
    address."""
    af = _af(m[1])
    if af == "ipv6" and _is_ip(m[2], 6):
        return (
            _cond(BGP_RMAP + "ipv6-nexthop", {BGP_RMAP + "ipv6-address": m[2]}),
            None,
        )
    return (
        _cond("frr-route-map:%s-next-hop-list" % af, {"list-name": m[2]}),
        ("access-list", (af, m[2])),
    )


def _bounded(word, leaf, top):
    """The number word as the schema's leaf holds it, up to top."""
    value = int(word)
    if value > top:
        raise ValueError(SCHEMA_RANGE % ("%s 0..%d" % (leaf, top)))
    return value


def _abbrev(word, least):
    """A pattern for word and the abbreviations vtysh takes for it: its
    prefixes of at least least characters."""
    return (
        word[:least]
        + "".join("(?:" + c for c in word[least:])
        + ")?" * (len(word) - least)
    )


def _tag(word):
    return 0 if word == "untagged" else int(word)


_COMMUNITY_WORDS = (
    "additive|internet|local-AS|no-advertise|no-export|no-peer|blackhole|"
    "graceful-shutdown|accept-own|accept-own-nexthop|llgr-stale|no-llgr"
)


def _lb(m):
    """set extcommunity bandwidth: the model's link-bandwidth container."""
    if m[1] == "cumulative":
        lb = {"lb-type": "cumulative-bandwidth"}
    elif m[1] == "num-multipaths":
        lb = {"lb-type": "computed-bandwidth"}
    else:
        lb = {"lb-type": "explicit-bandwidth", "bandwidth": int(m[1])}
    if m[2]:
        lb["two-octet-as-specific"] = True
    return _set(BGP_RMAP + "set-extcommunity-lb", {BGP_RMAP + "extcommunity-lb": lb})


def _metric(m):
    word = m[1]
    if word == "igp":
        value = {"use-igp": True}
    elif word == "aigp":
        value = {"use-aigp": True}
    elif word.endswith("rtt"):
        how = {"": "use", "+": "add", "-": "subtract"}[word[:-3]]
        value = {how + "-round-trip-time": True}
    elif word[0] == "+":
        value = {"add-metric": int(word[1:])}
    elif word[0] == "-":
        value = {"subtract-metric": int(word[1:])}
    else:
        value = {"value": int(word)}
    return _set("frr-route-map:set-metric", value)


def _community_string(words):
    additive = "additive" in words
    words = [w for w in words if w != "additive"]
    return " ".join(words + (["additive"] if additive else []))


NOT_ANY_MORE = "there is no match %s any more, /policy has nothing for it"


def _not_any_more(m):
    raise ValueError(NOT_ANY_MORE % m[1])


# The clauses of a route-map entry: pattern -> (match-condition or
# set-action, the list it names or None).
CLAUSES = [
    (
        r"match interface (\S+)",
        lambda m: (_cond("frr-route-map:interface", {"interface": m[1]}), None),
    ),
    (
        r"match (ip|ipv6) address prefix-list (\S+)",
        lambda m: (
            _cond(
                "frr-route-map:%s-prefix-list" % _af(m[1]),
                {"list-name": m[2]},
            ),
            ("prefix-list", (_af(m[1]), m[2])),
        ),
    ),
    (
        r"match (ip|ipv6) address (\S+)",
        lambda m: (
            _cond(
                "frr-route-map:%s-address-list" % _af(m[1]),
                {"list-name": m[2]},
            ),
            ("access-list", (_af(m[1]), m[2])),
        ),
    ),
    (
        r"match tag (\d+|untagged)",
        lambda m: (_cond("frr-route-map:match-tag", {"tag": _tag(m[1])}), None),
    ),
    (
        r"match metric (\d+)",
        lambda m: (_cond("frr-route-map:match-metric", {"metric": int(m[1])}), None),
    ),
    (
        r"match (community|large-community|extcommunity) (\S+)( exact-match| any)?",
        lambda m: (
            _cond(
                BGP_RMAP + "match-" + m[1],
                {BGP_RMAP + "comm-list": _comm_list(m[2], m[3])},
            ),
            (COMM_KINDS[m[1]], m[2]),
        ),
    ),
    (
        r"match alias (\S+)",
        lambda m: (_cond(BGP_RMAP + "match-alias", {BGP_RMAP + "alias": m[1]}), None),
    ),
    (
        r"match aspa (upstream|downstream) (valid|invalid|unknown)",
        lambda m: (
            _cond(
                BGP_RMAP + "aspa",
                {BGP_RMAP + "aspa-direction": m[1], BGP_RMAP + "aspa-state": m[2]},
            ),
            None,
        ),
    ),
    (
        r"match evpn route-type (ead|macip|multicast|es|prefix|[1-5])",
        lambda m: (
            _cond(
                BGP_RMAP + "evpn-route-type",
                {BGP_RMAP + "evpn-route-type": EVPN_ROUTE_TYPES.get(m[1], m[1])},
            ),
            None,
        ),
    ),
    (r"match (peer|src-peer) (\S+)", lambda m: (_peer(m), None)),
    (
        r"match (ip|ipv6) next-hop prefix-list (\S+)",
        lambda m: (
            _cond(
                "frr-route-map:%s-next-hop-prefix-list" % _af(m[1]),
                {"list-name": m[2]},
            ),
            ("prefix-list", (_af(m[1]), m[2])),
        ),
    ),
    (
        r"match (ip|ipv6) next-hop type (blackhole)",
        lambda m: (
            _cond(
                "frr-route-map:%s-next-hop-type" % _af(m[1]),
                {"%s-next-hop-type" % _af(m[1]): m[2]},
            ),
            None,
        ),
    ),
    (
        r"match (ip|ipv6) next-hop address (\S+)",
        lambda m: (
            _cond(
                BGP_RMAP + "%s-nexthop" % _af(m[1]),
                {BGP_RMAP + "%s-address" % _af(m[1]): m[2]},
            ),
            None,
        ),
    ),
    (r"match (ip|ipv6) next-hop (\S+)", _next_hop),
    (
        r"match source-protocol (\S+)",
        lambda m: (
            _cond(BGP_RMAP + "source-protocol", {BGP_RMAP + "source-protocol": m[1]}),
            None,
        ),
    ),
    (
        r"match (ip|ipv6) multicast-(source|group) prefix-list (\S+)",
        lambda m: (
            _cond(
                "frr-pim-route-map:%s-multicast-%s-prefix-list" % (_af(m[1]), m[2]),
                {"frr-pim-route-map:list-name": m[3]},
            ),
            ("prefix-list", (_af(m[1]), m[3])),
        ),
    ),
    (
        r"match (ip|ipv6) multicast-(source|group) (\S+)",
        lambda m: (
            _cond(
                "frr-pim-route-map:%s-multicast-%s" % (_af(m[1]), m[2]),
                {"frr-pim-route-map:%s-multicast-%s-address" % (_af(m[1]), m[2]): m[3]},
            ),
            None,
        ),
    ),
    (
        r"match multicast-interface (\S+)",
        lambda m: (
            _cond(
                "frr-pim-route-map:multicast-interface",
                {"frr-pim-route-map:multicast-interface": m[1]},
            ),
            None,
        ),
    ),
    (
        r"match (community-limit|extcommunity-limit) (\d+)",
        lambda m: (
            _cond(
                BGP_RMAP + "match-" + m[1],
                {BGP_RMAP + m[1]: _bounded(m[2], m[1], 1024)},
            ),
            None,
        ),
    ),
    (
        r"match as-path-count (\d+)",
        lambda m: (
            _cond(
                BGP_RMAP + "match-as-path-count",
                {BGP_RMAP + "as-path-count": _bounded(m[1], "as-path-count", 255)},
            ),
            None,
        ),
    ),
    (
        r"match (rpki|rpki-extcommunity) (valid|invalid|notfound)",
        lambda m: (_cond(BGP_RMAP + m[1], {BGP_RMAP + m[1]: m[2]}), None),
    ),
    (
        r"match local-preference (\d+)",
        lambda m: (
            _cond(
                BGP_RMAP + "match-local-preference",
                {BGP_RMAP + "local-preference": int(m[1])},
            ),
            None,
        ),
    ),
    (
        r"match multicast-source-interface (\S+)",
        lambda m: (
            _cond(
                "frr-pim-route-map:multicast-source-interface",
                {"frr-pim-route-map:multicast-source-interface": m[1]},
            ),
            None,
        ),
    ),
    (
        r"set extcommunity evpn rmac ([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})",
        lambda m: (
            _set(
                BGP_RMAP + "set-extcommunity-evpn-rmac",
                {BGP_RMAP + "extcommunity-evpn-rmac": m[1]},
            ),
            None,
        ),
    ),
    (
        r"match source-vrf (\S+)",
        lambda m: (
            _cond(BGP_RMAP + "source-vrf", {BGP_RMAP + "source-vrf": m[1]}),
            None,
        ),
    ),
    (r"set metric (\d+|[+-]\d+|igp|aigp|[+-]?rtt)", lambda m: (_metric(m), None)),
    (
        # no other set clause starts with "lo"
        r"set %s ([+-]?\d+)" % _abbrev("local-preference", 2),
        lambda m: (
            _set(
                "frr-bgp-route-map:set-local-preference",
                {"frr-bgp-route-map:local-pref": m[1]},
            ),
            None,
        ),
    ),
    (
        r"set community none",
        lambda m: (
            _set(BGP_RMAP + "set-community", {BGP_RMAP + "community-none": True}),
            None,
        ),
    ),
    (
        r"set community ((?:(?:\d+:\d+|%s) ?)+)" % _COMMUNITY_WORDS,
        lambda m: (
            _set(
                BGP_RMAP + "set-community",
                {BGP_RMAP + "community-string": _community_string(m[1].split())},
            ),
            None,
        ),
    ),
    (
        r"set large-community none",
        lambda m: (
            _set(
                BGP_RMAP + "set-large-community",
                {BGP_RMAP + "large-community-none": True},
            ),
            None,
        ),
    ),
    (
        r"set large-community ((?:\d+:\d+:\d+ ?|additive ?)+)",
        lambda m: (
            _set(
                BGP_RMAP + "set-large-community",
                {BGP_RMAP + "large-community-string": " ".join(m[1].split())},
            ),
            None,
        ),
    ),
    (
        r"set large-comm-list (?:(\S+) delete|delete (\S+))",
        lambda m: (
            _set(
                BGP_RMAP + "large-comm-list-delete",
                {BGP_RMAP + "comm-list-name": m[1] or m[2]},
            ),
            ("large-community-list", m[1] or m[2]),
        ),
    ),
    (
        r"set metric-type (type-1|type-2)",
        lambda m: (
            _set(
                "frr-ospf-route-map:metric-type",
                {"frr-ospf-route-map:metric-type": m[1]},
            ),
            None,
        ),
    ),
    (
        r"set origin (egp|igp|incomplete)",
        lambda m: (_set(BGP_RMAP + "set-origin", {BGP_RMAP + "origin": m[1]}), None),
    ),
    (
        r"set as-path (prepend|exclude) ((?:\d+(?:\.\d+)? ?)+)",
        lambda m: (
            _set(
                BGP_RMAP + "as-path-" + m[1],
                {BGP_RMAP + m[1] + "-as-path": " ".join(m[2].split())},
            ),
            None,
        ),
    ),
    (
        r"set as-path exclude all",
        lambda m: (
            _set(BGP_RMAP + "as-path-exclude", {BGP_RMAP + "exclude-as-path": "all"}),
            None,
        ),
    ),
    (
        r"set as-path prepend last-as (\d+)",
        lambda m: (
            _set(BGP_RMAP + "as-path-prepend", {BGP_RMAP + "last-as": int(m[1])}),
            None,
        ),
    ),
    (
        r"set as-path exclude (as-path-access-list (\S+))",
        lambda m: (
            _set(BGP_RMAP + "as-path-exclude", {BGP_RMAP + "exclude-as-path": m[1]}),
            ("as-path-list", m[2]),
        ),
    ),
    (
        r"set extcommunity (soo|nt) ((?:\S+ ?)+)",
        lambda m: (
            _set(
                BGP_RMAP + "set-extcommunity-" + m[1],
                {BGP_RMAP + "extcommunity-" + m[1]: " ".join(m[2].split())},
            ),
            None,
        ),
    ),
    (
        r"set atomic-aggregate",
        lambda m: (
            _set(
                BGP_RMAP + "atomic-aggregate", {BGP_RMAP + "atomic-aggregate": [None]}
            ),
            None,
        ),
    ),
    (
        r"set evpn gateway-ip (ipv4|ipv6) (\S+)",
        lambda m: (
            _set(
                BGP_RMAP + "set-evpn-gateway-ip-" + m[1],
                {BGP_RMAP + "evpn-gateway-ip-" + m[1]: m[2]},
            ),
            None,
        ),
    ),
    (
        r"set l3vpn next-hop encapsulation (gre|gretap)",
        lambda m: (
            _set(
                BGP_RMAP + "set-l3vpn-nexthop-encapsulation",
                {BGP_RMAP + "l3vpn-nexthop-encapsulation": m[1]},
            ),
            None,
        ),
    ),
    (
        r"set (?:(ip|ipv4|ipv6) vpn|vpn(v4|v6)) next-hop (\S+)",
        lambda m: (
            _set(
                BGP_RMAP + "%s-vpn-address" % _vpn_af(m),
                {BGP_RMAP + "%s-address" % _vpn_af(m): m[3]},
            ),
            None,
        ),
    ),
    (
        r"set (min|max)-metric (\d+)",
        lambda m: (
            _set("frr-route-map:set-%s-metric" % m[1], {m[1] + "-metric": int(m[2])}),
            None,
        ),
    ),
    (
        r"set forwarding-address (\S+)",
        lambda m: (
            _set(
                "frr-ospf6-route-map:forwarding-address",
                {"frr-ospf6-route-map:ipv6-address": m[1]},
            ),
            None,
        ),
    ),
    (
        r"set weight (\d+)",
        lambda m: (_set(BGP_RMAP + "weight", {BGP_RMAP + "weight": int(m[1])}), None),
    ),
    (
        r"set extcommunity rt ((?:[\d.]+:\d+ ?)+)",
        lambda m: (
            _set(
                BGP_RMAP + "set-extcommunity-rt",
                {BGP_RMAP + "extcommunity-rt": " ".join(m[1].split())},
            ),
            None,
        ),
    ),
    (
        r"set ipv6 next-hop (prefer-global|peer-address)",
        lambda m: (
            _set(BGP_RMAP + "ipv6-" + m[1], {BGP_RMAP + "preference": True}),
            None,
        ),
    ),
    (
        r"set ipv6 next-hop global (\S+)",
        lambda m: (
            _set(BGP_RMAP + "ipv6-nexthop-global", {BGP_RMAP + "ipv6-address": m[1]}),
            None,
        ),
    ),
    (
        r"set extcommunity bandwidth (\d+|cumulative|num-multipaths)( non-transitive)?",
        lambda m: (_lb(m), None),
    ),
    (
        r"set extcommunity none",
        lambda m: (
            _set(
                BGP_RMAP + "set-extcommunity-none",
                {BGP_RMAP + "extcommunity-none": True},
            ),
            None,
        ),
    ),
    (
        r"set extcommunity color ((?:\S+ ?)+)",
        lambda m: (
            _set(
                BGP_RMAP + "set-extcommunity-color",
                {BGP_RMAP + "extcommunity-color": " ".join(m[1].split())},
            ),
            None,
        ),
    ),
    (
        r"set ip next-hop (peer-address|unchanged)",
        lambda m: (
            _set(BGP_RMAP + "set-ipv4-nexthop", {BGP_RMAP + "ipv4-nexthop": m[1]}),
            None,
        ),
    ),
    (
        r"set ip next-hop (\d+\.\d+\.\d+\.\d+)",
        lambda m: (_set("frr-route-map:ipv4-next-hop", {"ipv4-address": m[1]}), None),
    ),
    (
        r"set comm-list (?:(delete|add|replace) (\S+)|(\S+) (delete|add|replace))",
        lambda m: (
            _set(
                BGP_RMAP + "comm-list-" + (m[1] or m[4]),
                {BGP_RMAP + "comm-list-name-" + (m[1] or m[4]): m[2] or m[3]},
            ),
            ("community-list", m[2] or m[3]),
        ),
    ),
    (
        r"set extended-comm-list (?:(\S+) delete|delete (\S+))",
        lambda m: (
            _set(
                BGP_RMAP + "extended-comm-list-delete",
                {BGP_RMAP + "comm-list-name": m[1] or m[2]},
            ),
            ("extended-community-list", m[1] or m[2]),
        ),
    ),
    (
        r"set tag (\d+|untagged)",
        lambda m: (_set("frr-route-map:set-tag", {"tag": _tag(m[1])}), None),
    ),
    (
        r"set sr-te color (\d+)",
        lambda m: (_set("frr-route-map:set-sr-te-color", {"policy": m[1]}), None),
    ),
    (
        # no other set clause starts with "ai"
        r"set %s (\+?\d+|igp-metric)" % _abbrev("aigp-metric", 2),
        lambda m: (
            _set(BGP_RMAP + "aigp-metric", {BGP_RMAP + "aigp-metric": m[1]}),
            None,
        ),
    ),
    (
        r"set as-path replace ((?:\S+ ?)+)",
        lambda m: (
            _set(
                BGP_RMAP + "as-path-replace",
                {BGP_RMAP + "replace-as-path": " ".join(m[1].split())},
            ),
            None,
        ),
    ),
    (
        r"set src (\S+)",
        lambda m: (
            _set(
                ZEBRA_RMAP + "src-address",
                {ZEBRA_RMAP + "ipv%d-src-address" % (6 if ":" in m[1] else 4): m[1]},
            ),
            None,
        ),
    ),
    (
        r"match (ip|ipv6) address prefix-len (\d+)",
        lambda m: (
            _cond(
                ZEBRA_RMAP + "%s-prefix-length" % _af(m[1]),
                {ZEBRA_RMAP + "%s-prefix-length" % _af(m[1]): int(m[2])},
            ),
            None,
        ),
    ),
    (
        r"match ip next-hop prefix-len (\d+)",
        lambda m: (
            _cond(
                ZEBRA_RMAP + "ipv4-next-hop-prefix-length",
                {ZEBRA_RMAP + "ipv4-prefix-length": int(m[1])},
            ),
            None,
        ),
    ),
    (
        r"match source-instance (\d+)",
        lambda m: (
            _cond(
                ZEBRA_RMAP + "source-instance",
                {ZEBRA_RMAP + "source-instance": int(m[1])},
            ),
            None,
        ),
    ),
    (
        r"match mac address (\S+)",
        lambda m: (
            _cond(BGP_RMAP + "mac-address-list", {BGP_RMAP + "list-name": m[1]}),
            ("access-list", ("mac", m[1])),
        ),
    ),
    (
        r"match evpn rd (\S+)",
        lambda m: (
            _cond(BGP_RMAP + "evpn-rd", {BGP_RMAP + "route-distinguisher": m[1]}),
            None,
        ),
    ),
    (
        r"match ip route-source prefix-list (\S+)",
        lambda m: (
            _cond(
                BGP_RMAP + "ip-route-source-prefix-list",
                {BGP_RMAP + "list-name": m[1]},
            ),
            ("prefix-list", ("ipv4", m[1])),
        ),
    ),
    (
        r"match ip route-source (\S+)",
        lambda m: (
            _cond(BGP_RMAP + "ip-route-source", {BGP_RMAP + "list-name": m[1]}),
            ("access-list", ("ipv4", m[1])),
        ),
    ),
    (
        r"match origin (egp|igp|incomplete)",
        lambda m: (_cond(BGP_RMAP + "match-origin", {BGP_RMAP + "origin": m[1]}), None),
    ),
    (
        r"match vpn dataplane (mpls|srv6|vxlan)",
        lambda m: (
            _cond(BGP_RMAP + "match-vpn-dataplane", {BGP_RMAP + "vpn-dataplane": m[1]}),
            None,
        ),
    ),
    (
        r"match evpn default-route",
        lambda m: (
            _cond(
                BGP_RMAP + "evpn-default-route",
                {BGP_RMAP + "evpn-default-route": [None]},
            ),
            None,
        ),
    ),
    (r"match (probability|script)( \S+)?", _not_any_more),
    (
        r"set (table|distance|label-index) (\d+)",
        lambda m: (_set(BGP_RMAP + m[1], {BGP_RMAP + m[1]: int(m[2])}), None),
    ),
    (
        r"set originator-id (\S+)",
        lambda m: (
            _set(BGP_RMAP + "originator-id", {BGP_RMAP + "originator-id": m[1]}),
            None,
        ),
    ),
    (
        r"set aggregator as (?:(\d+)\.)?(\d+) (\S+)",
        lambda m: (
            _set(
                BGP_RMAP + "aggregator",
                {
                    BGP_RMAP
                    + "aggregator": {
                        "aggregator-asn": (int(m[1] or 0) << 16) + int(m[2]),
                        "aggregator-address": m[3],
                    }
                },
            ),
            None,
        ),
    ),
    (
        r"match evpn vni (\d+)",
        lambda m: (
            _cond(BGP_RMAP + "evpn-vni", {BGP_RMAP + "evpn-vni": int(m[1])}),
            None,
        ),
    ),
    (
        r"match as-path (\S+)",
        lambda m: (
            _cond(BGP_RMAP + "as-path-list", {BGP_RMAP + "list-name": m[1]}),
            ("as-path-list", m[1]),
        ),
    ),
    (
        r"set ipv6 next-hop local (\S+)",
        lambda m: (_set("frr-route-map:ipv6-next-hop", {"ipv6-address": m[1]}), None),
    ),
]


def _vpn_af(m):
    "The family in set ipv4 vpn next-hop, or in set vpnv4 next-hop."
    return "ipv6" if "6" in (m[1] or m[2]) else "ipv4"


def _af(word):
    return "ipv4" if word == "ip" else "ipv6"


# The lines of a route-map entry vtysh takes unindented in the entry.
ENTRY_LINE = re.compile(r"(no )?(match|set|call|on-match|continue|description)( |$)")


# The lines of zebra that bind a route-map.
ZEBRA_BINDING = re.compile(
    r"(?:ip|ipv6) (?:protocol|nht) \S+ route-map (\S+)"
    r"|(?:ip|ipv6) import-table .* route-map (\S+)"
)
# The source-protocol clauses of the daemons that have one.
SOURCE_PROTOCOL = {
    "bgp": BGP_RMAP + "source-protocol",
    "zebra": "frr-zebra-route-map:source-protocol",
}


def _daemon(path):
    """The daemon whose own file path is: bgp, zebra, another daemon's
    name, or None for a file vtysh reads (integrated, or run-time text)."""
    name = os.path.basename(path)
    if name == "bgpd.conf":
        return "bgp"
    if name == "zebra.conf":
        return "zebra"
    m = re.fullmatch(r"([a-z0-9]+d)\.conf", name)
    return m[1] if m else None


def read(text, path, bgp_lists=True, zebra_maps=()):
    """The policy objects of one file: those of its classic text and those
    its YANG section holds already. Without bgp_lists the lists of BGP in
    the text are not read: their lines stay for a classic bgpd. zebra_maps:
    the route-maps zebra binds beside those the text binds."""
    res = Read(path, bgp_lists, zebra_maps)
    lines = classic.text_lines(text)
    for raw in lines:
        m = ZEBRA_BINDING.fullmatch(" ".join(raw.split()))
        if m:
            res.zebra_maps.add(m[1] or m[2])
    entry = None  # the route-map entry whose lines follow
    for lineno, raw in enumerate(lines, 1):
        # vtysh reads the words, whatever the space between them
        line = " ".join(raw.split())
        indented = raw[:1].isspace()
        if entry is not None:
            # vtysh stays in the entry over comments and blank lines
            if line in ("!", ""):
                continue
            if line == "exit" or not (indented or ENTRY_LINE.match(line)):
                entry = None
                if line == "exit":
                    res.lines.add(lineno)
                    continue
            else:
                res.lines.add(lineno)
                _clause(res, entry, lineno, line)
                continue
        try:
            entry = _top(res, lineno, line)
        except ValueError as err:
            res.refusals.append((lineno, line, "%s: %s" % (UNMAPPED, err)))
            res.lines.add(lineno)
            entry = None
    _order(res)
    _section(res, text, len(lines) + 1)
    return res


def _section(res, text, lineno):
    """The objects of the section of a file's text, whose divider is the
    line lineno, to res: one object of a name defined in the text and the
    section alike."""
    rest = text.splitlines()[lineno:]
    if lineno > len(text.splitlines()):
        return
    try:
        doc = classic.section_data("\n".join(rest), lineno)
    except classic.SectionError as err:
        res.refusals.append((lineno, classic.DIVIDER, str(err)))
        return
    for key, obj in objects_of_modules(doc).items():
        obj.path, obj.lineno = res.path, lineno
        known = res.objects.setdefault(key, obj)
        if known is not obj and _data(known) != _data(obj):
            name = obj.key if isinstance(obj.key, str) else " ".join(obj.key)
            res.refusals.append(
                (lineno, "", DIFFERS % (obj.kind, name, res.path, res.path))
            )


def _order(res):
    """Refuse a set clause that the model runs before an earlier set of its
    entry on the same attribute (lib/routemap_clauses.h: per attribute the
    clauses that clear it, then those that replace it, then those that add
    to it), where classic runs the sets in the order of the text."""
    rows, _ = oldformat.clause_table()
    for (kind, name), obj in res.objects.items():
        if kind != "route-map":
            continue
        for at, (seq, identity, line, lineno) in enumerate(obj.clauses):
            rank, attr = rows[identity][3:5]
            for before in obj.clauses[:at]:
                brank, battr = rows[before[1]][3:5]
                if before[0] != seq or not rank or battr != attr:
                    continue
                # an attribute set to none first is empty either way
                if before[2].endswith(" none"):
                    continue
                if RANKS[rank] < RANKS[brank]:
                    res.refusals.append(
                        (lineno, line, ORDER % (res.path, name, seq, before[2]))
                    )
                    break


def _top(res, lineno, line):
    """A top-level line: the route-map entry it opens, or None."""
    m = re.fullmatch(r"route-map (\S+) %s (\d+)" % _ACT, line)
    if m:
        res.lines.add(lineno)
        obj = res._obj("route-map", m[1], lineno, lambda: {"name": m[1]})
        seq = int(m[3])
        # an entry entered again keeps its clauses, its action changes
        entry = next((e for e in _entries(obj) if e["sequence"] == seq), None)
        if entry is None:
            entry = {"sequence": seq}
            _entries(obj).append(entry)
        entry["action"] = m[2]
        return (obj, entry)
    if re.match(r"route-map vpn ", line):
        # a binding of BGP's VPN leaking
        return None
    if re.match(r"route-map ", line):
        raise ValueError("a route-map line the converter does not know")
    m = re.fullmatch(r"(ip|ipv6) prefix-list (\S+) (.*)", line)
    if m:
        res.lines.add(lineno)
        _prefix_list(res, lineno, _af(m[1]), m[2], m[3])
        return None
    m = re.fullmatch(r"(?:(ipv6) )?access-list (\S+) (.*)", line)
    if m:
        res.lines.add(lineno)
        _access_list(res, lineno, "ipv6" if m[1] else "ipv4", m[2], m[3])
        return None
    m = re.fullmatch(r"mac access-list (\S+) (.*)", line)
    if m:
        res.lines.add(lineno)
        _access_list(res, lineno, "mac", m[1], m[2])
        return None
    if re.match(r"((ip|ipv6) prefix-list|(ipv6 |mac )?access-list)( |$)", line):
        res.lines.add(lineno)
        raise ValueError("a list line the converter does not know")
    if not res.bgp_lists:
        return None
    m = re.fullmatch(r"bgp as-path access-list (\S+)%s %s (.+)" % (_SEQ, _ACT), line)
    if m:
        res.lines.add(lineno)
        obj = res._obj("as-path-list", m[1], lineno, lambda: {"name": m[1]})
        seq = int(m[2]) if m[2] else _next_seq(obj)
        _entries(obj).append({"sequence": seq, "action": m[3], "regex": m[4]})
        return None
    m = re.fullmatch(
        r"bgp (community|large-community|extcommunity)-list "
        r"(?:(standard|expanded) (\S+)|(\d+))%s %s (.+)" % (_SEQ, _ACT),
        line,
    )
    if m:
        res.lines.add(lineno)
        if m[4]:
            # a number names a standard list up to 99, an expanded one above
            number = int(m[4])
            if not 1 <= number <= 500:
                raise ValueError("a list number out of range")
            kind = "standard" if number < 100 else "expanded"
        else:
            kind = m[2]
        _bgp_list(res, lineno, m[1], kind, m[3] or m[4], m[5], m[6], m[7])
        return None
    m = re.fullmatch(r"bgp community alias (\S+) (\S+)", line)
    if m:
        res.lines.add(lineno)
        _alias(res, lineno, m[1], m[2])
        return None
    if re.match(r"bgp (as-path|community|large-community|extcommunity)", line):
        res.lines.add(lineno)
        raise ValueError("a BGP list line the converter does not know")
    return None


def _clause(res, entry, lineno, line):
    obj, data = entry
    m = re.fullmatch(r"description (.+)", line)
    if m:
        data["description"] = m[1]
        return
    seq = data["sequence"]
    m = re.fullmatch(r"call (\S+)", line)
    if m:
        data["call"] = m[1]
        obj.name(seq, "call", ("route-map", m[1]))
        return
    m = re.fullmatch(r"on-match (next|goto (\d+))|continue (\d+)", line)
    if m:
        goto = m[2] or m[3]
        data["exit-policy"] = "goto" if goto else "next"
        data.pop("goto-value", None)
        if goto:
            data["goto-value"] = int(goto)
        return
    for pattern, build in CLAUSES:
        m = re.fullmatch(pattern, line)
        if m:
            try:
                node, ref = build(m)
            except ValueError as err:
                res.refusals.append((lineno, line, str(err)))
                return
            # a clause of the kind of an earlier one replaces it, the
            # later one runs last (classic route_map_add_set())
            key, leaf = (
                ("match-condition", "condition")
                if "condition" in node
                else ("set-action", "action")
            )
            if node.get("condition") == SOURCE_PROTOCOL["bgp"]:
                node = _source_protocol(res, obj, seq, m[1])
                if node is None:
                    res.refusals.append((lineno, line, NO_CLAUSE))
                    return
            identity = node[leaf]
            rule = classic_rule(identity)
            nodes = data.setdefault(key, [])
            for old in [n[leaf] for n in nodes if classic_rule(n[leaf]) == rule]:
                obj.name(seq, old, None)
            nodes[:] = [n for n in nodes if classic_rule(n[leaf]) != rule]
            nodes.append(node)
            obj.clauses = [
                c for c in obj.clauses if c[0] != seq or classic_rule(c[1]) != rule
            ]
            obj.clauses.append((seq, identity, line, lineno))
            obj.name(seq, identity, ref)
            return
    res.refusals.append((lineno, line, UNMAPPED))


def _source_protocol(res, obj, seq, value):
    """match source-protocol: the clause of the daemon of the file, None
    for a daemon without one. vtysh gives the line to bgpd and to zebra:
    the clause of zebra where zebra binds the map, else of bgpd."""
    daemon = _daemon(res.path)
    if daemon is None:
        obj.shared.add(seq)
        daemon = "zebra" if obj.key in res.zebra_maps else "bgp"
    if daemon not in SOURCE_PROTOCOL:
        return None
    identity = SOURCE_PROTOCOL[daemon]
    return _cond(identity, {identity: value})


def _prefix_list(res, lineno, af, name, rest):
    obj = res._obj(
        "prefix-list", (af, name), lineno, lambda: {"type": af, "name": name}
    )
    m = re.fullmatch(r"description (.+)", rest)
    if m:
        obj.data["remark"] = m[1]
        return
    m = re.fullmatch(r"(?:seq (\d+) )?%s (\S+)((?: (?:ge|le) \d+)*)" % _ACT, rest)
    if not m:
        raise ValueError("a prefix-list line the converter does not know")
    lengths = dict(re.findall(r"(ge|le) (\d+)", m[4]))
    seq = int(m[1]) if m[1] else _next_seq(obj)
    item = {"sequence": seq, "action": m[2]}
    if m[3] == "any":
        item["any"] = [None]
    else:
        net = ipaddress.ip_network(m[3], strict=False)
        if "ipv%d" % net.version != af:
            raise ValueError("a prefix of the other family")
        item[af + "-prefix"] = str(net)
        if "ge" in lengths:
            item[af + "-prefix-length-greater-or-equal"] = int(lengths["ge"])
        if "le" in lengths:
            item[af + "-prefix-length-lesser-or-equal"] = int(lengths["le"])
    _entries(obj).append(item)


def _access_list(res, lineno, af, name, rest):
    obj = res._obj(
        "access-list", (af, name), lineno, lambda: {"type": af, "name": name}
    )
    m = re.fullmatch(r"remark (.+)", rest)
    if m:
        obj.data["remark"] = m[1]
        return
    m = re.fullmatch(r"(?:seq (\d+) )?%s (.+)" % _ACT, rest)
    if not m:
        raise ValueError("an access-list line the converter does not know")
    seq = int(m[1]) if m[1] else _next_seq(obj)
    item = {"sequence": seq, "action": m[2]}
    value = m[3]
    zebra = re.fullmatch(r"(\S+/\d+)( exact-match)?", value)
    if value == "any":
        item["any"] = [None]
    elif af == "mac":
        if not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", value):
            raise ValueError("a MAC address the converter does not know")
        item["mac"] = value.lower()
    elif zebra:
        net = ipaddress.ip_network(zebra[1], strict=False)
        if "ipv%d" % net.version != af:
            raise ValueError("a prefix of the other family")
        item[af + "-prefix"] = str(net)
        if zebra[2]:
            item[af + "-exact-match"] = True
    else:
        item.update(_cisco(value, af))
    _entries(obj).append(item)


def _cisco_value(words, af, dest=False):
    """One address of a cisco-style access-list: host A, A WILDCARD or any,
    as the leaves of frr-filter, and the words left."""
    lead = "" if af == "ipv4" else "ipv6-"
    side = "destination-" if dest else ""
    version = 4 if af == "ipv4" else 6
    if words[:1] == ["any"]:
        return {lead + (side or "source-") + "any": [None]}, words[1:]
    if words[:1] == ["host"] and len(words) > 1 and _is_ip(words[1], version):
        return {lead + side + "host": words[1]}, words[2:]
    if len(words) > 1 and all(_is_ip(w, version) for w in words[:2]):
        net = {"address": words[0], "mask": words[1]}
        return {lead + side + "network": net}, words[2:]
    raise ValueError("an access-list line the converter does not know")


def _cisco(text, af):
    """The cisco-style forms of an access-list: standard (an address, a
    host or an address with its wildcard) or extended (ip or ipv6, a
    source and a destination)."""
    words = text.split()
    version = 4 if af == "ipv4" else 6
    if len(words) == 1 and _is_ip(words[0], version):
        words = ["host"] + words
    extended = words[0] == ("ip" if af == "ipv4" else "ipv6")
    value, words = _cisco_value(words[1:] if extended else words, af)
    if extended:
        dest, words = _cisco_value(words, af, True)
        value.update(dest)
    if words or (not extended and any(k.endswith("any") for k in value)):
        raise ValueError("an access-list line the converter does not know")
    return value


# The well-known communities of a standard community-list by the names
# bgpd reads, as the model's well-known values. "internet" is 0:0.
WELL_KNOWN = {
    "accept-own": "accept-own",
    "accept-own-nexthop": "accept-own-nexthop",
    "blackhole": "blackhole",
    "graceful-shutdown": "graceful-shutdown",
    "llgr-stale": "llgr-stale",
    "local-AS": "local-as",
    "no-advertise": "no-advertise",
    "no-export": "no-export",
    "no-llgr": "no-llgr",
    "no-peer": "no-peer",
}


def _bgp_list(res, lineno, which, type_, name, seq, action, rest):
    """A line of a community, large-community or extcommunity list."""
    kind = COMM_KINDS[which]
    obj = res._obj(kind, name, lineno, lambda: {"name": name, "type": type_})
    if obj.data["type"] != type_:
        raise ValueError("standard and expanded under one name")
    seq = int(seq) if seq else _next_seq(obj)
    item = {"sequence": seq, "action": action}
    large = which == "large-community"
    if type_ == "expanded":
        item["regex"] = rest
    elif which == "extcommunity":
        item.update(_ext_values(rest.split()))
    else:
        values, known = [], []
        for word in rest.split():
            if not large and word in WELL_KNOWN:
                known.append(WELL_KNOWN[word])
                continue
            if not large and word == "internet":
                word = "0:0"
            parts = word.split(":")
            if len(parts) != (3 if large else 2) or not all(p.isdigit() for p in parts):
                raise ValueError("a community value the converter does not map")
            values.append(
                dict(
                    zip(
                        ("global-admin", "local-data-1", "local-data-2")
                        if large
                        else ("global-admin", "local-admin"),
                        map(int, parts),
                    )
                )
            )
        if values:
            item["large-community" if large else "community"] = values
        if known:
            item["well-known"] = known
    _entries(obj).append(item)


def _color(value):
    """A color of the classic text: '<CO bits>:<color>' with the bits in
    binary (00, 01, 10, 11), or the color alone, which bgpd reads with the
    bits 01 (and 0 with the bits 00)."""
    if ":" in value:
        bits, color = value.split(":", 1)
        if not bits or set(bits) - set("01") or int(bits, 2) > 3:
            raise ValueError("a color whose Color-Only bits are not 00 to 11")
    else:
        bits, color = None, value
    if not color.isdigit() or int(color) > 0xFFFFFFFF:
        raise ValueError("a color that is no 32-bit number")
    co_bits = int(bits, 2) if bits is not None else (1 if int(color) else 0)
    return {"co-bits": co_bits, "value": int(color)}


def _ext_values(words):
    """The values of a standard extcommunity-list line: rt, soo and color,
    each before its value, as the model's route-target and route-origin
    sets and its colors."""
    out = {}
    if not words or len(words) % 2:
        raise ValueError("an extcommunity value without its type")
    for i in range(0, len(words), 2):
        which, value = words[i], words[i + 1]
        if which == "color":
            out.setdefault("color", []).append(_color(value))
            continue
        if which not in ("rt", "soo"):
            raise ValueError(
                "an extcommunity of type %s: the schema holds route targets, "
                "route origins and colors only" % which
            )
        try:
            case, admin, num = classic.parse_admin(value)
        except classic.Refused as err:
            raise ValueError(str(err))
        container = "route-target" if which == "rt" else "route-origin"
        out.setdefault(container, {}).setdefault(case, []).append(
            {"global-admin": admin, "local-admin": num}
        )
    return out


def _alias(res, lineno, community, alias):
    """bgp community alias: a community of two or three numbers."""
    parts = community.split(":")
    if not all(p.isdigit() for p in parts) or len(parts) not in (2, 3):
        raise ValueError("an alias of a value that is no community")
    if len(parts) == 2:
        kind, keys = "community-alias", ("global-admin", "local-admin")
    else:
        kind = "large-community-alias"
        keys = ("global-admin", "local-data-1", "local-data-2")
    key = tuple(int(p) for p in parts)
    data = dict(zip(keys, key))
    data["alias"] = alias
    # a later alias of the community replaces the earlier one
    res.objects.pop((kind, key), None)
    res._obj(kind, key, lineno, lambda: data)


def collect(reads):
    """One object per kind and key over the reads of a router's files:
    (objects, refusals as (path, lineno, text, reason))."""
    objects, refusals = {}, []
    for res in reads:
        for key, obj in res.objects.items():
            first = objects.setdefault(key, obj)
            if first is not obj and _data(first) != _data(obj):
                name = obj.key if isinstance(obj.key, str) else " ".join(obj.key)
                refusals.append(
                    (
                        obj.path,
                        obj.lineno,
                        "",
                        DIFFERS % (obj.kind, name, first.path, obj.path),
                    )
                )
    return objects, refusals


def classic_rule(identity):
    """The classic rule of a clause: route_map_add_match() and
    route_map_add_set() replace the clause of an entry with the same rule,
    which may be another identity of the model (set ip next-hop A.B.C.D and
    set ip next-hop peer-address)."""
    row = oldformat.clause_table()[0].get(identity)
    return row[5] if row else identity


def _not_applied(row, context):
    """Whether a binding of context drops the clause of row, as
    routemap_clause_honoured() decides for the daemon of the context."""
    rows, contexts = oldformat.clause_table()
    is_set, daemons, flags = row[:3]
    if "BGP" not in daemons:
        return True
    if not is_set:
        return False
    sets = contexts[context]
    if sets == "RIB":
        return not ({"F_RIB", "ROUTEMAP_CLAUSE_F_RIB_SET"} & flags)
    return sets == "NONE"


def undefined(objects, refs):
    """The refusals (lineno, text, reason) of the names the BGP binds,
    refs as (lineno, text, kind, key, context): a name objects lack, and a
    clause of a bound map, or a map it calls, that the context of the
    binding does not apply. Each at the first binding line that reaches
    it."""
    out, seen = [], set()
    rows, _ = oldformat.clause_table()

    def refuse(what, lineno, text, reason):
        if what not in seen:
            seen.add(what)
            out.append((lineno, text, reason))

    for lineno, text, kind, key, context in refs:
        todo, walked = [(kind, key)], set()
        while todo:
            ref = todo.pop(0)
            if ref in walked:
                continue
            walked.add(ref)
            obj = objects.get(ref)
            if obj is None:
                name = ref[1] if isinstance(ref[1], str) else " ".join(ref[1])
                refuse(ref, lineno, text, UNDEFINED % (ref[0], name))
                continue
            if ref[0] != "route-map":
                continue
            todo.extend(obj.refs)
            for seq, identity, line, _ in obj.clauses if context else ():
                if _not_applied(rows[identity], context):
                    reason = NOT_APPLIED % (ref[1], seq, line, context)
                    if identity == SOURCE_PROTOCOL["zebra"] and seq in obj.shared:
                        reason = SHARED_SOURCE % (ref[1], seq)
                    refuse((ref, seq, line, context), lineno, text, reason)
    return out


def _clause_ref(identity, value):
    """The policy object a clause of model data names, or None: the
    inverse of the names CLAUSES records."""
    name = identity.split(":", 1)[1]
    af = name[:3] if name.startswith("mac") else "ipv6" if "ipv6" in name else "ipv4"
    plain = {k.split(":", 1)[-1]: v for k, v in value.items()}
    if name.endswith("prefix-list"):
        return "prefix-list", (af, plain["list-name"])
    if name.endswith(("address-list", "next-hop-list", "route-source")):
        return "access-list", (af, plain["list-name"])
    if name == "as-path-list":
        return "as-path-list", plain["list-name"]
    m = re.fullmatch(r"match-(community|large-community|extcommunity)", name)
    if m:
        return COMM_KINDS[m[1]], plain["comm-list"]["comm-list-name"]
    m = re.fullmatch(r"comm-list-(add|delete|replace)", name)
    if m:
        return "community-list", plain["comm-list-name-" + m[1]]
    m = re.fullmatch(r"(large|extended)-comm-list-delete", name)
    if m:
        kind = "large-community-list" if m[1] == "large" else "extended-community-list"
        return kind, plain["comm-list-name"]
    m = re.fullmatch(r"as-path-access-list (\S+)", plain.get("exclude-as-path", ""))
    if m:
        return "as-path-list", m[1]
    return None


def objects_of_modules(doc):
    """The policy objects of the modules' data, as read() makes them of
    text: (kind, key) -> Obj with the names its clauses record. A clause's
    line is its identity."""
    out = {}
    for item in doc.get(RMAP, {}).get("route-map", []):
        obj = Obj("route-map", item["name"], item, "", 0)
        for entry in item.get("entry", []):
            seq = entry["sequence"]
            if "call" in entry:
                obj.name(seq, "call", ("route-map", entry["call"]))
            for name, leaf, value in (
                ("match-condition", "condition", "rmap-match-condition"),
                ("set-action", "action", "rmap-set-action"),
            ):
                for node in entry.get(name, []):
                    identity = node[leaf]
                    obj.clauses.append((seq, identity, identity, 0))
                    ref = _clause_ref(identity, node.get(value, {}))
                    obj.name(seq, identity, ref)
        out[("route-map", item["name"])] = obj
    for kind in ("prefix-list", "access-list"):
        for item in doc.get(FILTER, {}).get(kind, []):
            key = (item["type"], item["name"])
            out[(kind, key)] = Obj(kind, key, item, "", 0)
    for kind, items in doc.get(BGP_POLICY, {}).items():
        for item in items:
            if "name" in item:
                out[(kind, item["name"])] = Obj(kind, item["name"], item, "", 0)
    return out


def _data(obj):
    """The data of an object as its module holds it: entries by sequence."""
    data = dict(obj.data)
    if "entry" in data:
        data["entry"] = sorted(data["entry"], key=lambda e: e["sequence"])
    return data


def modules(objects):
    """The objects as the data of their modules."""
    doc = {}
    for (kind, _), obj in sorted(objects.items(), key=lambda i: str(i[0])):
        data = _data(obj)
        if kind == "route-map":
            doc.setdefault(RMAP, {}).setdefault("route-map", []).append(data)
        elif kind in ("prefix-list", "access-list"):
            doc.setdefault(FILTER, {}).setdefault(kind, []).append(data)
        else:
            doc.setdefault(BGP_POLICY, {}).setdefault(kind, []).append(data)
    return doc


def without_lines(text, lines):
    """text without the lines numbered in lines."""
    out = [raw for n, raw in enumerate(text.splitlines(), 1) if n not in lines]
    return "\n".join(out) + "\n" if out else ""
