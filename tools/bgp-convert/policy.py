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

import functools
import ipaddress
import os
import re

RMAP = "frr-route-map:lib"
FILTER = "frr-filter:lib"
BGP_POLICY = "frr-bgp-policy:bgp-policy"
BGP_RMAP = "frr-bgp-route-map:"
MODULES = {RMAP, FILTER, BGP_POLICY}

UNMAPPED = "a policy line the converter does not map yet"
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

CLAUSES_C = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib", "routemap_clauses.c"
)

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

    def __init__(self, path, bgp_lists=True):
        self.path = path
        self.bgp_lists = bgp_lists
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


def _comm_list(name, exact):
    data = {"comm-list-name": name}
    if exact:
        data["comm-list-name-exact-match"] = True
    return data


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
        r"match tag (\d+)",
        lambda m: (_cond("frr-route-map:match-tag", {"tag": int(m[1])}), None),
    ),
    (
        r"match metric (\d+)",
        lambda m: (_cond("frr-route-map:match-metric", {"metric": int(m[1])}), None),
    ),
    (
        r"match (community|large-community) (\S+)( exact-match)?",
        lambda m: (
            _cond(
                BGP_RMAP + "match-" + m[1],
                {BGP_RMAP + "comm-list": _comm_list(m[2], m[3])},
            ),
            (m[1] + "-list", m[2]),
        ),
    ),
    (
        r"match source-vrf (\S+)",
        lambda m: (
            _cond(BGP_RMAP + "source-vrf", {BGP_RMAP + "source-vrf": m[1]}),
            None,
        ),
    ),
    (r"set metric (\d+|[+-]\d+|igp|aigp)", lambda m: (_metric(m), None)),
    (
        r"set local-preference ([+-]?\d+)",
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
            None,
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
        r"set as-path (prepend|exclude) ((?:\d+ ?)+)",
        lambda m: (
            _set(
                BGP_RMAP + "as-path-" + m[1],
                {BGP_RMAP + m[1] + "-as-path": " ".join(m[2].split())},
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
        r"set comm-list (\S+) (delete|add|replace)",
        lambda m: (
            _set(
                BGP_RMAP + "comm-list-" + m[2],
                {BGP_RMAP + "comm-list-name-" + m[2]: m[1]},
            ),
            ("community-list", m[1]),
        ),
    ),
    (
        r"set extended-comm-list (\S+) delete",
        lambda m: (
            _set(
                BGP_RMAP + "extended-comm-list-delete",
                {BGP_RMAP + "comm-list-name": m[1]},
            ),
            ("extcommunity-list", m[1]),
        ),
    ),
    (
        r"set tag (\d+)",
        lambda m: (_set("frr-route-map:set-tag", {"tag": int(m[1])}), None),
    ),
    (
        r"set sr-te color (\d+)",
        lambda m: (_set("frr-route-map:set-sr-te-color", {"policy": m[1]}), None),
    ),
    (
        r"set aigp-metric (\d+|igp-metric)",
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
        r"set src (\d+\.\d+\.\d+\.\d+)",
        lambda m: (
            _set(
                "frr-zebra-route-map:src-address",
                {"frr-zebra-route-map:ipv4-src-address": m[1]},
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
        r"match (ip|ipv6) multicast-group prefix-list (\S+)",
        lambda m: (
            _cond(
                "frr-pim-route-map:%s-multicast-group-prefix-list" % _af(m[1]),
                {"frr-pim-route-map:list-name": m[2]},
            ),
            ("prefix-list", (_af(m[1]), m[2])),
        ),
    ),
    (
        r"set ipv6 next-hop local (\S+)",
        lambda m: (_set("frr-route-map:ipv6-next-hop", {"ipv6-address": m[1]}), None),
    ),
]


def _af(word):
    return "ipv4" if word == "ip" else "ipv6"


# The lines of a route-map entry vtysh takes unindented in the entry.
ENTRY_LINE = re.compile(r"(no )?(match|set|call|on-match|continue|description)( |$)")


def read(text, path, bgp_lists=True):
    """The policy objects of one file's text. Without bgp_lists the lists
    of BGP are not read: their lines stay for a classic bgpd."""
    res = Read(path, bgp_lists)
    entry = None  # the route-map entry whose lines follow
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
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
    return res


def _order(res):
    """Refuse a set clause that the model runs before an earlier set of its
    entry on the same attribute (lib/routemap_clauses.h: per attribute the
    clauses that clear it, then those that replace it, then those that add
    to it), where classic runs the sets in the order of the text."""
    rows, _ = clause_table()
    for (kind, name), obj in res.objects.items():
        if kind != "route-map":
            continue
        for at, (seq, identity, line, lineno) in enumerate(obj.clauses):
            _, _, _, rank, attr = rows[identity]
            for before in obj.clauses[:at]:
                _, _, _, brank, battr = rows[before[1]]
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
        r"bgp (community|large-community)-list (standard|expanded) (\S+)%s %s (.+)"
        % (_SEQ, _ACT),
        line,
    )
    if m:
        res.lines.add(lineno)
        _bgp_list(res, lineno, m)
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
            node, ref = build(m)
            # a clause of the kind of an earlier one replaces it, the
            # later one runs last (classic route_map_add_set())
            key, leaf = (
                ("match-condition", "condition")
                if "condition" in node
                else ("set-action", "action")
            )
            identity = node[leaf]
            nodes = data.setdefault(key, [])
            nodes[:] = [n for n in nodes if n[leaf] != identity]
            nodes.append(node)
            obj.clauses = [c for c in obj.clauses if c[:2] != (seq, identity)]
            obj.clauses.append((seq, identity, line, lineno))
            obj.name(seq, identity, ref)
            return
    res.refusals.append((lineno, line, UNMAPPED))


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
    if af == "ipv4" and " " in m[3]:
        item.update(_cisco(m[3]))
    elif " " in m[3]:
        raise ValueError("an access-list line the converter does not know")
    elif m[3] == "any":
        item["any"] = [None]
    elif af == "mac":
        if not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", m[3]):
            raise ValueError("a MAC address the converter does not know")
        item["mac"] = m[3].lower()
    else:
        item[af + "-prefix"] = str(ipaddress.ip_network(m[3], strict=False))
    _entries(obj).append(item)


_IPV4 = r"\d+\.\d+\.\d+\.\d+"


def _cisco_value(words, prefix=""):
    """One address of a cisco-style access-list: host A, A WILDCARD or any,
    as the leaves of frr-filter, and the words left."""
    if words[:1] == ["any"]:
        return {(prefix or "source-") + "any": [None]}, words[1:]
    if words[:1] == ["host"] and len(words) > 1 and re.fullmatch(_IPV4, words[1]):
        return {prefix + "host": words[1]}, words[2:]
    if len(words) > 1 and all(re.fullmatch(_IPV4, w) for w in words[:2]):
        net = {"address": words[0], "mask": words[1]}
        return {prefix + "network": net}, words[2:]
    raise ValueError("an access-list line the converter does not know")


def _cisco(text):
    """The cisco-style forms of an IPv4 access-list: standard (an address)
    or extended (ip, a source and a destination)."""
    words = text.split()
    extended = words[0] == "ip"
    value, words = _cisco_value(words[1:] if extended else words)
    if extended:
        dest, words = _cisco_value(words, "destination-")
        value.update(dest)
    if words:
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


def _bgp_list(res, lineno, m):
    large = m[1] == "large-community"
    kind = "large-community-list" if large else "community-list"
    obj = res._obj(kind, m[3], lineno, lambda: {"name": m[3], "type": m[2]})
    if obj.data["type"] != m[2]:
        raise ValueError("standard and expanded under one name")
    seq = int(m[4]) if m[4] else _next_seq(obj)
    item = {"sequence": seq, "action": m[5]}
    if m[2] == "expanded":
        item["regex"] = m[6]
    else:
        values, known = [], []
        for word in m[6].split():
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


def collect(reads):
    """One object per kind and key over the reads of a router's files:
    (objects, refusals as (path, lineno, text, reason))."""
    objects, refusals = {}, []
    for res in reads:
        for key, obj in res.objects.items():
            first = objects.setdefault(key, obj)
            if first is not obj and first.data != obj.data:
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


@functools.lru_cache()
def clause_table(path=CLAUSES_C):
    """The rows of lib/routemap_clauses.c, the inventory the model checks a
    bound map with: ({"module:identity": (set clause, daemons, flags, rank,
    attribute)}, {context name: the set clauses it keeps: ALL, NONE or
    RIB})."""
    with open(path) as f:
        text = re.sub(r"/\*.*?\*/", "", f.read(), flags=re.S)
    mods = dict(re.findall(r'#define (MOD_\w+)\s+"([^"]+)"', text))
    rows = {}
    body = text[text.index("routemap_clauses[] = {") :]
    body = body[: body.index("\n};")]
    for row in re.split(r"\n\s*\{ (?=MOD_)", body)[1:]:
        m = re.match(
            r'(MOD_\w+), "([^"]+)", (CL_MATCH|CL_SET),\s*"[^"]*",\s*([^,]+),', row
        )
        if not m:
            continue
        daemons = set(re.findall(r"D_(\w+)", m[4]))
        flags = set(re.findall(r"\.flags = (\w+)", row))
        rank = re.search(r'RANK\((\w+), "([^"]+)"\)', row)
        rows["%s:%s" % (mods[m[1]], m[2])] = (
            m[3] == "CL_SET",
            daemons,
            flags,
            rank[1] if rank else None,
            rank[2] if rank else None,
        )
    contexts = dict(
        re.findall(
            r'\[ROUTEMAP_CTX_\w+\] = \{ "([^"]+)", \w+, ROUTEMAP_SETS_(\w+)', text
        )
    )
    return rows, contexts


def _not_applied(row, context):
    """Whether a binding of context drops the clause of row, as
    routemap_clause_honoured() decides for the daemon of the context."""
    rows, contexts = clause_table()
    is_set, daemons, flags, _, _ = row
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
    rows, _ = clause_table()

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
                    refuse(
                        (ref, seq, line, context),
                        lineno,
                        text,
                        NOT_APPLIED % (ref[1], seq, line, context),
                    )
    return out


def modules(objects):
    """The objects as the data of their modules."""
    doc = {}
    for (kind, _), obj in sorted(objects.items(), key=lambda i: str(i[0])):
        data = dict(obj.data)
        if "entry" in data:
            data["entry"] = sorted(data["entry"], key=lambda e: e["sequence"])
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
