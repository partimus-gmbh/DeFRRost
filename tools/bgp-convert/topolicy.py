# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A configuration with route-maps and lists (frr-route-map, frr-filter,
frr-bgp-policy) into one with /policy (frr-policy).

Only a form is converted that gives the same verdict, the same changes and
the same deciding entry for every route. Everything else refuses the whole
file, with its line and the reason, and nothing is left out in silence:
what falls away because it does nothing is a note.
"""

import copy
import ipaddress
import re

import classic
import conffile
import model
import oldformat
import policy
import policyfamilies
import policycheck
import policyplaces
from policyplaces import plain

TOP = "frr-policy:policy"
NAME = re.compile(r"[!#-&(-\[\]-~]{1,128}")

NOT_CALLED = "a %s is not converted: write what it does as entries"
UNDEFINED = "names the %s %s, which is not there"
TAKEN = "the new name %s of %s %s is taken already"
THERE = "the new name %s of a %s is there in /policy already"
BAD_NAME = "the name %r: a name has 1 to 128 printable characters, none a space, a quote or a backslash"
EMPTY = "has no entry: that is no list in one place and every route in another"
BEFORE = "entry %s denies before entry %s permits: a set has no order"
TWICE = "entries %s and %s are the same prefix with the same kind of length"
NO_WORD = "%s has no word in /policy"
REFUSED_AT = "%s is refused at %s, where the map is bound"
NOT_APPLIED = "%s is no clause of %s, where the map is bound"
OTHER_GATEWAY = "a gateway IP of the other family than the prefix"
SKIPS_IBGP = "set as-path %s works for external neighbors alone today, and %s"

WELL_KNOWN = {
    "graceful-shutdown": 0,
    "accept-own": 1,
    "route-filter-translated-v4": 2,
    "route-filter-v4": 3,
    "route-filter-translated-v6": 4,
    "route-filter-v6": 5,
    "llgr-stale": 6,
    "no-llgr": 7,
    "accept-own-nexthop": 8,
    "blackhole": 666,
    "no-export": 0xFF01,
    "no-advertise": 0xFF02,
    "local-as": 0xFF03,
    "no-peer": 0xFF04,
}
WELL_KNOWN_NAMES = {(0xFFFF, v): k for k, v in WELL_KNOWN.items()}

IGP_METRIC_MAX = {"OSPF": 16777215, "OSPF6": 16777215, "ISIS": 4261412864}

ADDRESS_LEAVES = {
    "ipv4-address",
    "ipv6-global",
    "ipv6-link-local",
    "ipv6-prefer-global",
}
MAPPED = ipaddress.ip_network("::ffff:0:0/96")
FAMILIES = policyfamilies.IPV4 + policyfamilies.IPV6 + policyfamilies.EVPN
FAMILIES += policyfamilies.FLOWSPEC

# the kinds of communities: the word in /policy, the list of today
COMMUNITY = "community"
LARGE = "large-community"
EXTENDED = "extended-community"


class Refused(Exception):
    "A form that has none in /policy."


class Result:
    "What became of a file: the refusals and the notes, (line, text) each."

    def __init__(self):
        self.refusals = []
        self.notes = []

    def refuse(self, line, text):
        if (line, text) not in self.refusals:
            self.refusals.append((line, text))

    def note(self, line, text):
        if (line, text) not in self.notes:
            self.notes.append((line, text))


def _plain_keys(node):
    "node with the names of its members without their modules."
    if isinstance(node, dict):
        return {plain(k): _plain_keys(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_plain_keys(v) for v in node]
    return node


def _number(text, top=0xFFFFFFFF, what="a number"):
    if not re.fullmatch(r"\d+", str(text)) or int(text) > top:
        raise Refused("%r is not %s up to %d" % (text, what, top))
    return int(text)


def _as_number(text):
    m = re.fullmatch(r"(\d+)\.(\d+)", text)
    if m and int(m[1]) <= 0xFFFF and int(m[2]) <= 0xFFFF:
        return (int(m[1]) << 16) + int(m[2])
    number = _number(text, what="an AS number")
    if not number:
        raise Refused("the AS 0")
    return number


# Values of communities. A value is a tuple that is the same for the same
# octets: ("community", high, low), ("large", a, b, c),
# (set, case, administrator, number), ("color", number) or
# ("raw", type, sub-type, value).


def community_value(high, low):
    return ("community", high, low)


def community_words(text):
    "The values of a set community text and whether it adds."
    out, additive = [], False
    for word in text.split():
        name = word.lower()
        m = re.fullmatch(r"(\d+):(\d+)", word)
        if name == "additive":
            additive = True
        elif m and int(m[1]) <= 0xFFFF and int(m[2]) <= 0xFFFF:
            out.append(community_value(int(m[1]), int(m[2])))
        elif name in WELL_KNOWN:
            out.append(community_value(0xFFFF, WELL_KNOWN[name]))
        elif name == "internet":
            out.append(community_value(0, 0))
        elif word.isdigit() and int(word) <= 0xFFFFFFFF:
            out.append(community_value(int(word) >> 16, int(word) & 0xFFFF))
        else:
            raise Refused("the community %r" % word)
    return out, additive


def large_words(text):
    out, additive = [], False
    for word in text.split():
        parts = word.split(":")
        if word == "additive":
            additive = True
        elif len(parts) == 3:
            out.append(("large",) + tuple(_number(p) for p in parts))
        else:
            raise Refused("the large community %r" % word)
    return out, additive


def extended_words(which, text):
    "The values of a set extcommunity text of one type."
    out = []
    for word in text.split():
        if which == "color":
            out.append(color_value(policy._color(word)))
        elif which == "node-target":
            address, _, number = word.partition(":")
            if number not in ("", "0"):
                raise Refused("the node target %r with a number" % word)
            out.append(("node-target", str(ipaddress.IPv4Address(address))))
        else:
            try:
                case, admin, number = classic.parse_admin(word)
            except classic.Refused as err:
                raise Refused(str(err)) from err
            out.append((which, case, admin, number))
    return out


def color_value(color):
    if not color.get("co-bits"):
        return ("color", color["value"])
    # the two bits are the first of the four reserved octets
    octets = "%04x%08x" % (color["co-bits"] << 14, color["value"])
    return ("raw", "0x03", "0x0b", "0x" + octets)


def entry_values(entry):
    "The values of an entry of a standard list of today."
    out = [
        community_value(v["global-admin"], v["local-admin"])
        for v in entry.get("community", [])
    ]
    for name in entry.get("well-known", []):
        out.append(community_value(0xFFFF, WELL_KNOWN[plain(name).lower()]))
    for v in entry.get("large-community", []):
        out.append(("large", v["global-admin"], v["local-data-1"], v["local-data-2"]))
    for which in ("route-target", "route-origin"):
        for case, values in entry.get(which, {}).items():
            out += [(which, case, v["global-admin"], v["local-admin"]) for v in values]
    out += [color_value(c) for c in entry.get("color", [])]
    return out


def values_data(values):
    "The leaves of /policy that hold values, each once, in a fixed order."
    out = {}
    for value in sorted(set(values), key=str):
        kind = value[0]
        if kind == "community":
            name = WELL_KNOWN_NAMES.get(value[1:])
            if name:
                out.setdefault("well-known", []).append(name)
            else:
                out.setdefault("community", []).append(
                    {"global-admin": value[1], "local-admin": value[2]}
                )
        elif kind == "large":
            names = ("global-admin", "local-data-1", "local-data-2")
            out.setdefault("large-community", []).append(dict(zip(names, value[1:])))
        elif kind == "node-target":
            out.setdefault(kind, {}).setdefault("router-id", []).append(value[1])
        elif kind == "color":
            out.setdefault("color", []).append(value[1])
        elif kind == "raw":
            # the key is the type with the sub-type, it holds all values
            held = out.setdefault("raw", [])
            key = {"type": value[1], "sub-type": value[2]}
            if held and {k: held[-1][k] for k in key} == key:
                held[-1]["value"].append(value[3])
            else:
                held.append(dict(key, value=[value[3]]))
        else:
            out.setdefault(kind, {}).setdefault(value[1], []).append(
                {"global-admin": value[2], "local-admin": value[3]}
            )
    return out


# Patterns. A pattern of today reads the whole attribute as one text, one
# of /policy each value by itself.

_SPACE = re.compile(r"\.|\[\^|\\[^.]|[ ,{}()]\B|\[[^]]* [^]]*\]")


def _core(pattern, extended):
    """A pattern without what stands for the edges of a value: (whether the
    value starts there, the rest, whether it ends there)."""
    start = pattern[:1] in ("^", "_")
    end = pattern[-1:] in ("$", "_") and not pattern.endswith("\\$")
    core = pattern[1 if start else 0 : len(pattern) - (1 if end else 0)]
    if "_" in core or (extended and "_" in (pattern[:1], pattern[-1:])):
        raise Refused("the pattern %r: _ stands inside of a value there" % pattern)
    return start, core, end


def value_pattern(pattern, whole, extended):
    """pattern for one value. whole: today it reads the attribute as one
    text, so it must not see more than one value of it."""
    start, core, end = _core(pattern, extended)
    if whole:
        if pattern[:1] == "^" or pattern[-1:] == "$":
            raise Refused(
                "the pattern %r spans the whole attribute: a pattern reads one value"
                % pattern
            )
        if not start:
            core = re.sub(r"^(\.\*)+", "", core)
        if not end:
            core = re.sub(r"(\.\*)+$", "", core)
        if re.search(r"\\|\.|\[\^|[ ^$]", core) or (
            "|" in re.sub(r"\([^()]*\)", "", core) and (start or end)
        ):
            raise Refused(
                "the pattern %r can match across two values: a pattern reads one value"
                % pattern
            )
    try:
        empty = re.fullmatch(core, "") is not None
    except re.error as err:
        raise Refused("the pattern %r" % pattern) from err
    if empty and (start or end or (whole and extended)):
        raise Refused("the pattern %r also takes a route without a value" % pattern)
    if not core:
        return ".*"
    return ("^" if start else "") + core + ("$" if end else "")


# Prefix lists.


def length_type(prefix, low, high):
    """The type of an entry of /policy that takes the lengths low to high
    of prefix, with its leaves."""
    length, full = prefix.prefixlen, prefix.max_prefixlen
    if not length <= low <= high <= full:
        raise Refused("the lengths %d to %d of %s" % (low, high, prefix))
    if low == high == length:
        return {"type": "exact"}
    if (low, high) == (length, full):
        return {"type": "orlonger"}
    if (low, high) == (length + 1, full):
        return {"type": "longer"}
    if low == length:
        return {"type": "through", "max-length": high}
    return {"type": "range", "min-length": low, "max-length": high}


def prefix_entry(entry, family):
    "An entry of a prefix list of today as one of /policy."
    if "any" in entry:
        prefix = "0.0.0.0/0" if family == "ipv4" else "::/0"
        return {"ip-prefix": prefix, "type": "orlonger"}
    prefix = ipaddress.ip_network(entry[family + "-prefix"], strict=False)
    low = entry.get(family + "-prefix-length-greater-or-equal") or 0
    high = entry.get(family + "-prefix-length-lesser-or-equal") or 0
    if not low and not high:
        low = high = prefix.prefixlen
    else:
        low = low or prefix.prefixlen
        high = high or prefix.max_prefixlen
    return dict({"ip-prefix": str(prefix)}, **length_type(prefix, low, high))


def access_entry(entry, family, next_hop):
    "An entry of an access list of today as one of a prefix list."
    v6 = "ipv6-" if family == "ipv6" else ""
    if "any" in entry or v6 + "source-any" in entry:
        if any("destination" in k for k in entry):
            raise Refused("a destination in an access list")
        return prefix_entry({"any": [None]}, family)
    if any("destination" in k for k in entry) or v6 + "network" in entry:
        raise Refused("a wildcard mask or a destination in an access list")
    if v6 + "host" in entry:
        address = ipaddress.ip_address(entry[v6 + "host"])
        if not next_hop and not int(address) & 1:
            # it compares the address alone, whatever the length is
            raise Refused("a host that is also the address of a network")
        return {
            "ip-prefix": "%s/%d" % (address, address.max_prefixlen),
            "type": "exact",
        }
    prefix = ipaddress.ip_network(entry[family + "-prefix"], strict=False)
    exact = (
        entry.get(family + "-exact-match") or prefix.prefixlen == prefix.max_prefixlen
    )
    return {"ip-prefix": str(prefix), "type": "exact" if exact else "orlonger"}


def permits(entries):
    """The permits of an ordered list, whose denies all stand behind them:
    there they do what the end of the list does."""
    last = None
    for entry in entries:
        if entry["action"] == "deny":
            last = last or entry
        elif last is not None:
            raise Refused(BEFORE % (last["sequence"], entry["sequence"]))
    return [e for e in entries if e["action"] == "permit"]


class Tree:
    "The lists and statements of /policy that a conversion makes."

    def __init__(self, there):
        # what the file has below /policy already stays as it is
        self.there = there
        self.lists = {}

    def add(self, kind, name, data):
        """Hold data under name, unless it is there with other data."""
        if NAME.fullmatch(name) is None:
            raise Refused(BAD_NAME % name)
        if any(one["name"] == name for one in self.there.get(kind, [])):
            raise Refused(THERE % (name, kind))
        held = self.lists.setdefault(kind, {})
        if name in held and held[name] != data:
            raise Refused(TAKEN % (name, "a", kind))
        held[name] = data
        return name

    def data(self):
        out = copy.deepcopy(self.there)
        for kind, held in sorted(self.lists.items()):
            if held:
                out[kind] = out.get(kind, []) + [
                    dict({"name": n}, **held[n]) for n in sorted(held)
                ]
        return out


KIND = {
    COMMUNITY: "community-list",
    LARGE: "large-community-list",
    EXTENDED: "extended-community-list",
}


class Lists:
    """The lists of today by kind and name, and what each becomes for the
    reader that names it."""

    def __init__(self, doc, lines, result):
        self.result = result
        self.tree = Tree(doc.get(TOP, {}))
        self.used = set()
        self.old = {}
        self.line = {}
        library = _plain_keys(doc.get(policy.FILTER, {}))
        held = _plain_keys(doc.get(policy.BGP_POLICY, {}))
        for kind, items, top in (
            ("prefix-list", library.get("prefix-list", []), "lib"),
            ("access-list", library.get("access-list", []), "lib"),
        ):
            for at, item in enumerate(items):
                self._hold(
                    kind, (item["type"], item["name"]), item, lines, (top, kind, at)
                )
        for kind, items in held.items():
            for at, item in enumerate(items):
                key = item["alias"] if "alias" in item else item["name"]
                if (kind, key) in self.old:
                    result.refuse(
                        lines.get(("bgp-policy", kind, at), 0),
                        "the alias %s stands for two values" % key,
                    )
                self._hold(kind, key, item, lines, ("bgp-policy", kind, at))
        self.families = {}
        for kind, key in self.old:
            if kind in ("prefix-list", "access-list"):
                self.families.setdefault((kind, key[1]), set()).add(key[0])

    def _hold(self, kind, key, item, lines, path):
        item = dict(item)
        if "entry" in item:
            item["entry"] = sorted(item["entry"], key=lambda e: e["sequence"])
        self.old[(kind, key)] = item
        self.line[(kind, key)] = lines.get(path, 0)

    def find(self, kind, key):
        found = self.old.get((kind, key))
        if found is None:
            name = key if isinstance(key, str) else " ".join(key)
            raise Refused(UNDEFINED % (kind, name))
        self.used.add((kind, key))
        if "entry" not in found and "alias" not in found:
            raise Refused("the %s %s %s" % (kind, found["name"], EMPTY))
        return found

    def _described(self, old, data):
        if "remark" in old:
            return dict({"description": old["remark"]}, **data)
        return data

    # prefixes and addresses

    def prefix_name(self, family, name):
        both = len(self.families.get(("prefix-list", name), ())) > 1
        return "%s-%s" % (name, family) if both else name

    def _prefixes(self, name, old, entries, source):
        seen, out = {}, []
        for entry, new in zip(source, entries):
            key = (new["ip-prefix"], new["type"])
            if key in seen:
                raise Refused(TWICE % (seen[key], entry["sequence"]))
            seen[key] = entry["sequence"]
            out.append(new)
        data = {"prefix": out} if out else {}
        return self.tree.add("prefix-list", name, self._described(old, data))

    def prefix_list(self, family, name):
        "The name in /policy of a prefix list of today."
        old = self.find("prefix-list", (family, name))
        source = permits(old["entry"])
        entries = [prefix_entry(e, family) for e in source]
        new = self.prefix_name(family, name)
        if new != name and ("prefix-list", (family, new)) in self.old:
            raise Refused(TAKEN % (new, "prefix-list", name))
        return self._prefixes(new, old, entries, source)

    def default_routes(self):
        "The name of a list of the default route of both families."
        name = "default-routes"
        if any(k == "prefix-list" and n[1] == name for k, n in self.old):
            raise Refused("the name of the prefix-list %s is needed, rename it" % name)
        both = [{"ip-prefix": p, "type": "exact"} for p in ("0.0.0.0/0", "::/0")]
        return self.tree.add("prefix-list", name, {"prefix": both})

    def access_list(self, family, name, next_hop=False):
        "The name in /policy of an access list of plain prefixes."
        old = self.find("access-list", (family, name))
        source = permits(old["entry"])
        entries = [access_entry(e, family, next_hop) for e in source]
        new = name + "-acl"
        if len(self.families[("access-list", name)]) > 1:
            new += "-" + family
        if any(k == "prefix-list" and n[1] == new for k, n in self.old):
            raise Refused(TAKEN % (new, "access-list", name))
        return self._prefixes(new, old, entries, source)

    def mac_list(self, name):
        old = self.find("access-list", ("mac", name))
        entries = []
        for entry in permits(old["entry"]):
            if "any" in entry:
                raise Refused("the MAC list %s permits any: a set has no any" % name)
            entries.append({"address": entry["mac"].lower()})
        unique = [e for at, e in enumerate(entries) if e not in entries[:at]]
        data = {"mac": unique} if unique else {}
        return self.tree.add("mac-list", name, self._described(old, data))

    # AS paths

    def as_path_list(self, name, edits=False):
        """The name of an AS path list. edits: its reader takes ASes out by
        it and does not look at the verb of an entry."""
        old = self.find("as-path-list", name)
        denies = any(e["action"] == "deny" for e in old["entry"])
        new = name
        if edits and denies:
            new = name + "-permits"
            if ("as-path-list", new) in self.old:
                raise Refused(TAKEN % (new, "as-path-list", name))
        entries = [
            {
                "name": str(e["sequence"]),
                "action": "permit" if edits else e["action"],
                "regular-expression": e["regex"],
            }
            for e in old["entry"]
        ]
        return self.tree.add("as-path-list", new, {"entry": entries})

    # communities

    def _set(self, kind, name, values):
        return self.tree.add(KIND[kind], name, values_data(values))

    def _patterns(self, kind, name, patterns):
        unique = [p for at, p in enumerate(patterns) if p not in patterns[:at]]
        return self.tree.add(
            KIND[kind].replace("-list", "-regex-list"),
            name,
            {"regular-expression": unique},
        )

    def condition(self, kind, name, how):
        """How a list of communities is asked, as the leaves below from.
        how: all (an entry of the list whose values the route all has), any
        (a value of the route in the list) or exact (an entry that is what
        the route has)."""
        old = self.find(KIND[kind], name)
        entries = old["entry"]
        plain_ = [e for e in entries if e["action"] == "permit"]
        denies = len(plain_) < len(entries)
        extended = kind == EXTENDED
        if old["type"] == "expanded":
            if how == "any" and denies:
                raise Refused(
                    "any-match of the %s %s, which has a deny: the order of the "
                    "values of the route decides" % (KIND[kind], name)
                )
            asked = [
                (e, value_pattern(e["regex"], how != "any", extended)) for e in entries
            ]
            if not denies:
                new = self._patterns(kind, name, [p for _, p in asked])
                return {kind: {"regex-list": new, "match": "any-member"}}
            return self._ordered(
                kind,
                name,
                [
                    (e["action"], str(e["sequence"]), [p], "regex-list", "any-member")
                    for e, p in asked
                ],
            )
        if how == "any":
            if denies and plain_:
                raise Refused(
                    "any-match of the %s %s, which has a deny: the order of the "
                    "values of the route decides" % (KIND[kind], name)
                )
            if plain_:
                values = [v for e in plain_ for v in entry_values(e)]
                new = self._set(kind, name, values)
                return {kind: {"list": new, "match": "any-member"}}
        single = all(len(set(entry_values(e))) == 1 for e in entries)
        if not denies and how == "all" and single:
            new = self._set(kind, name, [v for e in entries for v in entry_values(e)])
            return {kind: {"list": new, "match": "any-member"}}
        word = "exactly-these" if how == "exact" else "all-members"
        if not denies and len(entries) == 1:
            new = self._set(kind, name, entry_values(entries[0]))
            return {kind: {"list": new, "match": word}}
        return self._ordered(
            kind,
            name + ("-exact" if how == "exact" else ""),
            [
                (e["action"], str(e["sequence"]), entry_values(e), "list", word)
                for e in entries
            ],
        )

    def _ordered(self, kind, name, entries):
        """A list whose order counts, as a statement: a reject for a deny,
        an accept for a permit, each with a list of its own."""
        out = []
        for action, at, values, leaf, word in entries:
            own = "%s-%s" % (name, at)
            if (KIND[kind], own) in self.old:
                raise Refused(TAKEN % (own, KIND[kind], name))
            if leaf == "list":
                self._set(kind, own, values)
            else:
                self._patterns(kind, own, values)
            out.append(
                {
                    "name": at,
                    "from": {kind: {leaf: own, "match": word}},
                    "action": {"type": "accept" if action == "permit" else "reject"},
                }
            )
        statement = "%s-%s" % (KIND[kind], name)
        self.tree.add(
            "policy-statement",
            statement,
            {"entry": out, "default-action": {"type": "reject"}},
        )
        return {"policy": statement}

    def removed(self, kind, name):
        "The leaves below remove for a list whose permits are taken off."
        old = self.find(KIND[kind], name)
        entries = old["entry"]
        if old["type"] == "expanded":
            if any(e["action"] == "deny" for e in entries):
                raise Refused(
                    "the %s %s takes values off and has a deny: patterns have no order"
                    % (KIND[kind], name)
                )
            patterns = [
                value_pattern(e["regex"], False, kind == EXTENDED) for e in entries
            ]
            return {"regex-list": self._patterns(kind, name, patterns)}
        decided, off = set(), []
        for entry in entries:
            for value in entry_values(entry):
                if value not in decided and entry["action"] == "permit":
                    off.append(value)
                decided.add(value)
        if not off:
            return None
        denies = any(e["action"] == "deny" for e in entries)
        return {"list": self._set(kind, name + ("-off" if denies else ""), off)}

    def given(self, name):
        "The list of the values that a community list adds: its permits."
        old = self.find("community-list", name)
        if old["type"] == "expanded":
            raise Refused("the community-list %s of patterns adds nothing" % name)
        values = [
            v for e in old["entry"] if e["action"] == "permit" for v in entry_values(e)
        ]
        if not values:
            raise Refused("the community-list %s without a permit adds nothing" % name)
        denies = any(e["action"] == "deny" for e in old["entry"])
        return self._set(COMMUNITY, name + ("-on" if denies else ""), values)

    def alias(self, name):
        kinds = [
            k
            for k in ("community-alias", "large-community-alias")
            if (k, name) in self.old
        ]
        if len(kinds) != 1:
            raise Refused(
                "the alias %s, which %s"
                % (name, "is not there" if not kinds else "both kinds of alias have")
            )
        self.find(kinds[0], name)
        return {kinds[0]: name}

    def aliases(self):
        for (kind, name), old in self.old.items():
            if not kind.endswith("alias"):
                continue
            if kind == "community-alias":
                value = community_value(old["global-admin"], old["local-admin"])
            else:
                value = ("large",) + tuple(
                    old[k] for k in ("global-admin", "local-data-1", "local-data-2")
                )
            try:
                self.tree.add(kind, name, {"value": values_data([value])})
            except Refused as err:
                self.result.refuse(self.line[(kind, name)], str(err))

    def rest(self):
        """The lists that nothing names: a set where the list is one, so
        that it is there for the policy the operator writes next."""
        for (kind, key), old in self.old.items():
            if (kind, key) in self.used or kind.endswith("alias"):
                continue
            if kind == "access-list" and key[0] != "mac":
                continue
            try:
                if kind == "prefix-list":
                    self.prefix_list(*key)
                elif kind == "access-list":
                    self.mac_list(key[1])
                elif kind == "as-path-list":
                    self.as_path_list(key)
                else:
                    word = next(k for k, v in KIND.items() if v == kind)
                    self.condition(word, key, "all")
            except Refused as err:
                name = key if isinstance(key, str) else key[1]
                self.result.refuse(
                    self.line[(kind, key)], "%s %s: %s" % (kind, name, err)
                )


ROUTE_TYPE = {
    "macip": "mac-ip",
    "multicast": "inclusive-multicast",
    "prefix": "ip-prefix",
    "ead": "ethernet-ad",
    "es": "ethernet-segment",
}
ROUTE_TYPES = tuple(ROUTE_TYPE.values())

# the types of the EVPN routes that have what an action changes
HAVE_FIELD = {
    "gateway-ip": {"ip-prefix"},
    "l2vni": {"mac-ip"},
    "l3vni": {"mac-ip", "ip-prefix"},
    "router-mac": {"mac-ip", "ip-prefix"},
    "rt2-mpls-label1": {"mac-ip"},
    "rt2-mpls-label2": {"mac-ip"},
    "rt5-mpls-label": {"ip-prefix"},
}


EVPN = "l2vpn-evpn"
# conditions of today on the prefix of a route, which no action changes
OF_THE_PREFIX = {
    "ipv4-prefix-list",
    "ipv6-prefix-list",
    "ipv4-address-list",
    "ipv6-address-list",
    "ipv4-prefix-length",
    "ipv6-prefix-length",
    "mac-address-list",
    "evpn-route-type",
    "evpn-default-route",
    "evpn-rd",
}


class Entry:
    "The from and the action of an entry while its clauses come in."

    def __init__(self):
        self.cond = {}
        self.action = {}

    def put(self, where, path, value):
        node = where
        for name in path[:-1]:
            node = node.setdefault(name, {})
        if path[-1] in node:
            if node[path[-1]] == value:
                return
            raise Refused("two values for %s in one entry" % "/".join(path))
        node[path[-1]] = value


class Map:
    "One route-map of today and the statement it becomes."

    def __init__(self, conv, data, path, uses):
        self.conv = conv
        self.lists = conv.lists
        self.data = data
        self.path = path
        # the policy, which is not the map where the map becomes two
        self.name = data["name"]
        self.uses = uses
        self.places = {u.place for u in self.uses}

    def line(self, *more):
        path = self.path + more
        while path and path not in self.conv.lines:
            path = path[:-1]
        return self.conv.lines.get(path, 0)

    def only_decides(self):
        """Take the actions out: a place of the map changes no route, and a
        commit refuses them there. Not where an entry behind can read what an
        action wrote, its answer would be another one."""
        old = self.data["name"]
        self.data = copy.deepcopy(self.data)
        entries = self.data.get("entry", [])
        behind = {e["sequence"]: self._entries_behind(e) for e in entries}
        for at, entry in enumerate(entries):
            sequence = entry["sequence"]
            asks = [
                e["sequence"]
                for e in behind[sequence]
                if _conditions(e) - OF_THE_PREFIX
            ]
            for one in entry.get("set-action", []):
                name = one["action"].split(":", 1)[1]
                try:
                    # a map with a clause that the daemon does not have takes
                    # no route, it is not one without the clause
                    self._applied(one["action"])
                    if asks and name != "src-address":
                        raise Refused(
                            "entry %d can ask for what %s wrote, and %s takes no "
                            "action" % (asks[0], name, self.uses[0])
                        )
                except Refused as err:
                    self._refuse(("entry", at), sequence, str(err))
                    continue
                self.conv.result.note(
                    self.line("entry", at),
                    "route-map %s entry %d: %s does nothing at %s: left out"
                    % (old, sequence, name, self._sites()),
                )
        for entry in entries:
            entry.pop("set-action", None)

    def _sites(self):
        "The places of the map in words."
        found = [s for u in self.uses for s in policyplaces.sites(u, self.conv.head)]
        return ", ".join("%s %s" % site for site in dict.fromkeys(found))

    def convert(self):
        entries = sorted(
            enumerate(self.data.get("entry", [])), key=lambda e: e[1]["sequence"]
        )
        out = []
        for at, (index, entry) in enumerate(entries):
            new = self._entry(entry, ("entry", index), at == len(entries) - 1)
            out.extend(new)
        data = {}
        if "description" in self.data:
            data["description"] = self.data["description"]
        if out:
            data["entry"] = out
        last = out[-1] if out else {}
        if "from" in last or last.get("action", {}).get("type") not in (
            "accept",
            "reject",
        ):
            data["default-action"] = {"type": "reject"}
        if "optimization-disabled" in self.data or "optimization" in self.data:
            self.conv.result.note(
                self.line(),
                "route-map %s: match-optimization changes no result" % self.name,
            )
        try:
            self.lists.tree.add("policy-statement", self.name, data)
        except Refused as err:
            self.conv.result.refuse(self.line(), "route-map %s: %s" % (self.name, err))

    def _refuse(self, where, sequence, text):
        self.conv.result.refuse(
            self.line(*where), "route-map %s entry %d: %s" % (self.name, sequence, text)
        )

    def _entry(self, entry, where, last):
        sequence = entry["sequence"]
        new = {"name": str(sequence)}
        if "description" in entry:
            new["description"] = entry["description"]
        for word in ("call", "goto-value"):
            if word in entry:
                self._refuse(where, sequence, NOT_CALLED % word.split("-")[0])
                return []
        if entry.get("exit-policy") == "goto":
            self._refuse(where, sequence, NOT_CALLED % "goto")
            return []
        into = Entry()
        good = True
        for kind, leaf, value in (
            ("match-condition", "condition", "rmap-match-condition"),
            ("set-action", "action", "rmap-set-action"),
        ):
            for at, clause in enumerate(entry.get(kind, [])):
                identity = clause[leaf]
                short = identity.split(":", 1)[1]
                try:
                    if kind == "set-action" and entry["action"] == "deny":
                        raise Refused("a set in an entry that denies")
                    self._applied(identity)
                    if kind == "match-condition":
                        self._match(into, short, identity, clause[value])
                    else:
                        self._set(into, short, clause[value])
                except (Refused, ValueError, KeyError) as err:
                    text = str(err) if not isinstance(err, KeyError) else "no %s" % err
                    self._refuse(where + (kind, at), sequence, "%s: %s" % (short, text))
                    good = False
        if not good:
            return []
        if into.cond:
            new["from"] = into.cond
        new["action"] = dict({"type": self._type(entry, where, last)}, **into.action)
        try:
            self._together(entry, into)
            self._refused_here(new)
            types = _no_route_has(into.cond, into.action)
            return self._by_routes(entry, new, types)
        except Refused as err:
            self._refuse(where, sequence, str(err))
        return [new]

    def _by_routes(self, entry, new, types):
        """The entries that new becomes. The check of a binding of EVPN wants
        the type of the route, and its family, beside a field that not every
        route has, and a tenant's prefix route has no type when it is asked:
        one entry for the routes that have the same of the fields that new
        changes, one for the prefix routes of a tenant, and one behind them
        for the rest. types are those that its conditions take.

        The name of an entry says its routes: 10-mac-ip, 10-ip-prefix-ipv4,
        and 10-evpn where one entry is for all that have a field. The rest
        keeps the name 10."""
        change = new["action"].get("evpn")
        asked = {u.family for u in self._asked(new.get("from", {}))}
        if not change or EVPN not in asked:
            return [new]
        others = [f for f in FAMILIES if f in asked and f != EVPN]
        goes_on = new["action"]["type"] == "next-entry"
        alike, families = _routes_alike(change, types, _conditions(entry))
        rest = alike.pop(frozenset(), None)

        def one(name, fields, asks=None, family=None):
            made = copy.deepcopy(new)
            made["name"] = "-".join([new["name"]] + name)
            if family:
                made.setdefault("from", {})["family"] = family
            if asks:
                made.setdefault("from", {}).setdefault("evpn", {}).update(asks)
            del made["action"]["evpn"]
            if fields:
                made["action"]["evpn"] = {
                    k: v for k, v in change.items() if k in fields
                }
            return made

        out = []
        # the gateway first: an entry behind it that ends the walk needs no family
        for fields in sorted(alike, key=lambda f: "gateway-ip" not in f):
            exact = "gateway-ip" in fields or goes_on
            for name, asks in _said(alike[fields], families, exact, fields):
                if len(alike) == 1 or name == ["mac-ip", "ip-prefix"]:
                    name = ["evpn"]
                out.append(one(name, fields, asks, others and [EVPN]))
        if others:
            out.append(one(others, change, family=others))
        if rest and goes_on:
            for at, (name, asks) in enumerate(_said(rest, families, True, ())):
                out.append(one(name if at else [], (), asks, others and [EVPN]))
        elif rest:
            out.append(one([], ()))
        elif len(out) == 1:
            out[0]["name"] = new["name"]
        return out

    def _type(self, entry, where, last):
        exits = entry.get("exit-policy")
        if entry["action"] == "deny":
            if exits:
                self.conv.result.note(
                    self.line(*where),
                    "route-map %s entry %d: on-match behind a deny is never read"
                    % (self.name, entry["sequence"]),
                )
            return "reject"
        if exits != "next":
            return "accept"
        if last:
            if "default-originate" in self.places:
                self._refuse(
                    where,
                    entry["sequence"],
                    "on-match next in the last entry: a default route goes out "
                    "without its changes today",
                )
            return "accept"
        return "next-entry"

    def _applied(self, identity):
        "Refuse a clause that a daemon of a binding does not have."
        row = self.conv.rows.get(identity)
        if row is None:
            raise Refused(NO_WORD % identity)
        for use in self.uses:
            daemons = {"PIM", "PIM6"} if use.daemon == "PIM" else {use.daemon}
            if not daemons & row[1]:
                raise Refused(NOT_APPLIED % (identity.split(":", 1)[1], use))

    def _refused_here(self, new):
        leaves = {}
        for part in ("from", "action"):
            for path, value, _ in policyplaces.walk(new.get(part, {})):
                leaves[leaf_name((part,) + path, self.conv.known)] = value
        asked = {leaf for leaf in leaves if leaf.startswith("from/")}
        for use in self._asked(new.get("from", {})):
            refused = self.conv.refused.get((use.place, use.family))
            if refused is None:
                if use.daemon in ("BGP", "ZEBRA"):
                    raise Refused("no policy can be bound at %s" % use)
                continue
            if use.place in policyplaces.ASKED_AS_OWN and any(
                leaf.startswith("from/received-from/") for leaf in asked
            ):
                raise Refused("%s is asked as a route of this router today" % use)
            unseen = sorted(asked - policyplaces.SEEN.get(use.place, asked))
            if unseen:
                raise Refused(self._of_an_empty_route(use, unseen[0], leaves))
            for leaf in sorted(refused & set(leaves)):
                why = REFUSED_AT % (leaf, use)
                if use.place in policyplaces.NOWHERE.get(leaf, ()):
                    why += (
                        ": no route has it there, the entry was never true. Bind a "
                        "route-map without it"
                    )
                raise Refused(why)

    @staticmethod
    def _of_an_empty_route(use, leaf, leaves):
        "What a condition said where the route-map saw an empty route."
        why = "%s sees no attribute of the route today: %s " % (use, leaf)
        if leaf not in policyplaces.EMPTY_ROUTE:
            return why + "had the same answer for every route there"
        if leaves[leaf] == policyplaces.EMPTY_ROUTE[leaf]:
            return why + "was true for every route there. Write the entry without it"
        return why + "was true for no route there. Bind a route-map without the entry"

    def _together(self, entry, into):
        "What two clauses of one entry cannot say, or say only today."
        names = {
            c["condition"].split(":", 1)[1] for c in entry.get("match-condition", [])
        }
        if {"ipv4-prefix-list", "ipv6-prefix-list"} <= names:
            raise Refused("two prefix lists of two families in one entry")
        evpn = into.cond.get("evpn", {})
        if "l2vni" in evpn and evpn.setdefault("route-type", ["mac-ip"]) != ["mac-ip"]:
            raise Refused(
                "the L2 VNI of a route of another type than mac-ip is not asked today"
            )
        action = into.action
        self._community_changes(entry, action)
        words = set(action.get("next-hop", {}))
        if len(words) > 1 and words - ADDRESS_LEAVES:
            raise Refused("two words for the next hop: " + ", ".join(sorted(words)))
        if {"gateway-ip", "router-mac"} <= set(action.get("evpn", {})):
            raise Refused("a gateway IP beside a router MAC: only one stays today")
        metric = action.get("metric", {})
        self._metric_of_a_protocol(metric)
        if metric.get("set") == "aigp" and "aigp-metric" in action:
            raise Refused("the metric from the AIGP metric beside a change of it")
        bounds = {"minimum", "maximum"} & set(metric)
        if bounds and isinstance(metric.get("set"), int):
            raise Refused("a bound beside a fixed metric")
        if len(bounds) == 2 and metric["minimum"] > metric["maximum"]:
            raise Refused("a minimum above the maximum of the metric")
        behind = self._entries_behind(entry)
        if any(u.daemon in policyplaces.IGP for u in self.uses):
            later = [a for e in behind for a in _actions(e)]
            if bounds and "set-metric" in dict(later):
                raise Refused("a bound before an entry that changes the metric again")
            sums = any(n == "set-metric" and "value" not in v for n, v in later)
            if {"set", "add", "subtract"} & set(metric) and sums:
                raise Refused(
                    "two entries that both change the metric: the second replaces "
                    "the first today, and adds to it afterwards"
                )
        names = {name for name, _ in _actions(entry)}
        if "set-extcommunity-none" in names:
            read = _reads_encapsulation(names)
            for later in behind:
                read = read or _reads_encapsulation(
                    {name for name, _ in _actions(later)} | _conditions(later)
                )
            if read:
                raise Refused(
                    "a label or the dataplane, by the encapsulation that goes with "
                    "the extended communities: today it stays"
                )
        self._builds_on(entry, behind)
        aigp = dict(_actions(entry)).get("aigp-metric", {})
        if metric and aigp.get("aigp-metric") == "igp-metric":
            raise Refused("the AIGP metric from the IGP beside a change of the metric")
        gateway = [
            c["action"]
            for c in entry.get("set-action", [])
            if "set-evpn-gateway-ip" in c["action"]
        ]
        for name in gateway:
            family = name.rsplit("-", 1)[1]
            for use in self.uses:
                if not (use.family or family).startswith((family, "l2vpn")):
                    raise Refused("a gateway IP of %s at %s" % (family, use))

    def _entries_behind(self, entry):
        "The entries that a route can come to after entry changed it."
        behind = []
        if _goes_on(entry):
            for one in sorted(self.data["entry"], key=lambda e: e["sequence"]):
                if one["sequence"] > entry["sequence"]:
                    behind.append(one)
                if _ends_every_walk(one):
                    break
        return behind

    def _builds_on(self, entry, behind):
        """Refuse an entry behind this one that builds on what this one set in
        one of several fields."""
        hops = [_is_address(c) for c in _actions(entry) if c[0] in NEXT_HOP_ACTIONS]
        ends_at_0 = any(
            name == "set-local-preference"
            and re.match(r"-|\+?0*$", value["local-pref"])
            for name, value in _actions(entry)
        )
        words = [v for n, v in _actions(entry) if n == ENCAPSULATION]
        router_mac = "set-extcommunity-evpn-rmac" in dict(_actions(entry))
        for later in behind:
            for one in _actions(later):
                name, value = one
                if hops and name in NEXT_HOP_ACTIONS:
                    if not (all(hops) and _is_address(one)):
                        raise Refused(
                            "entry %d says the next hop again: what the first one "
                            "said stays beside it today" % later["sequence"]
                        )
                if ends_at_0 and name == "set-local-preference":
                    if value["local-pref"][0] in "+-":
                        raise Refused(
                            "entry %d changes the local preference again: 0 counts "
                            "as none today" % later["sequence"]
                        )
                if name == ENCAPSULATION and any(value != w for w in words):
                    raise Refused(
                        "entry %d says another encapsulation: both count today"
                        % later["sequence"]
                    )
            if router_mac and "set-extcommunity-none" in dict(_actions(later)):
                raise Refused(
                    "entry %d takes all extended communities off: the router MAC "
                    "goes with them, today it stays" % later["sequence"]
                )
            if hops and _conditions(later) & NEXT_HOP_CONDITIONS:
                raise Refused(
                    "entry %d asks for the next hop that an entry before it set"
                    % later["sequence"]
                )

    def _metric_of_a_protocol(self, metric):
        "Refuse a metric that ospfd, ospf6d or isisd do not take."
        for use in self.uses:
            top = IGP_METRIC_MAX.get(use.daemon)
            if top is None:
                continue
            for word, value in metric.items():
                if not isinstance(value, int):
                    raise Refused("a metric of %s is a number" % use.daemon)
                if use.daemon == "ISIS" and word != "set":
                    raise Refused("a metric of ISIS is set, not changed")
                if value > top:
                    raise Refused("a metric of %s is at most %d" % (use.daemon, top))

    def _community_changes(self, entry, action):
        """The changes of one attribute of communities in the order they run:
        what is taken off, what is set, what is added. A set stands alone in
        /policy."""
        names = {c["action"].split(":", 1)[1] for c in entry.get("set-action", [])}
        for kind in (COMMUNITY, LARGE, EXTENDED):
            remove = action.get(kind, {}).get("remove", {})
            if "all" in remove:
                # nothing is left for a list
                for leaf in set(remove) - {"all"}:
                    del remove[leaf]
        for kind in (COMMUNITY, LARGE):
            change = action.get(kind, {})
            if "set" not in change:
                continue
            if {"set-community", "comm-list-replace"} <= names and kind == COMMUNITY:
                if "add" not in change:
                    raise Refused("two sets of the community in one entry")
                # the list replaces, the additive text adds to it
            if change.pop("remove", None) is not None:
                self.conv.result.note(
                    self.line(),
                    "route-map %s entry %d: the set replaces what is left of the %s"
                    % (self.name, entry["sequence"], kind),
                )
            for leaf, new in change.pop("add", {}).items():
                if change["set"].setdefault(leaf, new) != new:
                    raise Refused("two lists for the %s in one entry" % kind)

    # conditions

    def _asked(self, cond):
        "The bindings whose routes an entry with the conditions cond is for."
        families = cond.get("family")
        return [u for u in self.uses if families is None or u.family in families]

    def _guarded(self, into, clause):
        """The condition clause asks for the family or the kind of the route
        before its value. Where its new word does not, the entry names the
        families it is for."""
        never = None
        by_table = clause in policyfamilies.OF_THE_TABLE
        leaks = [u for u in self.uses if u.place in policyfamilies.FROM_VPN]
        for use in self.uses:
            if by_table and use in leaks:
                continue
            table = policyfamilies.CONDITIONS.get(use.daemon, {})
            said = policyfamilies.answer(table, clause, use.family)
            if said is None and use.family in policyfamilies.FLOWSPEC:
                raise Refused(
                    "it is never true for a rule of %s today, and would be in a policy"
                    % use
                )
            if said is None:
                raise Refused("it asks the routes of %s in another way today" % use)
            if said == policyfamilies.NEVER and use.place == "default-originate":
                # the entry is for no route there, and its condition counts today:
                # the map is asked about the routes of the table
                raise Refused("it is never true at %s" % use)
            if said == policyfamilies.NEVER:
                never = never or use
        if not never:
            return
        if by_table and leaks:
            raise Refused(
                "it is true for paths of the VPN table at %s and never at %s: bind "
                "a route-map of its own at one of them" % (leaks[0], never)
            )
        alike = set()
        for daemon in {u.daemon for u in self.uses}:
            table = policyfamilies.CONDITIONS.get(daemon, {})
            alike |= set(table[clause][0]) if clause in table else set()
        seldom = set(policyfamilies.SELDOM) - {u.family for u in self.uses}
        families = [f for f in FAMILIES if f not in seldom]
        families = into.cond.get("family", families)
        both = [f for f in families if f in alike]
        if not both:
            raise Refused("no route has the family of every condition of the entry")
        into.cond["family"] = both

    def _works(self, into, clause):
        """Whether the action clause does something where the entry runs.
        Refused where it does at one binding and does not at another."""
        works, idle = None, None
        for use in self._asked(into.cond):
            if use.daemon != "BGP":
                continue
            said = policyfamilies.answer(policyfamilies.BGP_ACTIONS, clause, use.family)
            if clause == "ipv6-next-hop" and use.place in policyplaces.MADE:
                said = policyfamilies.NEVER
            if use.family in policyfamilies.FLOWSPEC and use.place != "import-policy":
                said = None
            if said is None:
                raise Refused("it changes the routes of %s in another way today" % use)
            if said == policyfamilies.NEVER:
                idle = use
            else:
                works = use
        if idle is not None and works is not None:
            raise Refused("it does nothing at %s, and works at another binding" % idle)
        if idle is not None:
            where = "for the routes of " + idle.family
            if clause == "ipv6-next-hop":
                where = "at %s" % idle
            self._idle(clause, where)
        return idle is None

    def _idle(self, clause, where):
        self.conv.result.note(
            self.line(),
            "route-map %s: %s does nothing %s" % (self.name, clause, where),
        )

    def _session_works(self, into, clause, version):
        """Whether the address of the sender is one of version, so that
        clause takes it. Refused where the file does not say it."""
        found = {
            u.session
            for u in self._asked(into.cond)
            if u.place not in policyplaces.SENDING
        }
        if not found or found == {version}:
            return True
        if None in found or version in found:
            raise Refused("the family of the session is not known, or not one")
        self._idle(clause, "over an IPv%d session" % found.pop())
        return False

    def _one_sender(self):
        """Refuse a question for the sender where a leaked route can come:
        today it is asked as a route of this router."""
        for use in self.uses:
            if self.conv.leaks and use.place not in policyplaces.RECEIVING:
                raise Refused(
                    "a leaked route has another neighbor there today: %s" % use
                )

    def _next_hop_asked(self, family, new):
        """Refuse a condition on the next hop where BGP asks for it only in
        routes of one family today, by the family of the route."""
        for use in self.uses:
            if use.daemon != "BGP":
                continue
            for one in self.lists.tree.lists["prefix-list"][new].get("prefix", []):
                net = ipaddress.ip_network(one["ip-prefix"])
                if family == "ipv4" and ipaddress.IPv4Address(0) in net:
                    raise Refused(
                        "the list also takes 0.0.0.0, which an IPv4 route with an "
                        "IPv6 next hop has today"
                    )
                if family == "ipv6" and net.overlaps(MAPPED):
                    raise Refused(
                        "the list also takes mapped IPv4 addresses, which are IPv4 "
                        "next hops afterwards"
                    )

    def _blackhole(self):
        for use in self.uses:
            if use.daemon != "ZEBRA" and use.place != "redistribute":
                raise Refused(
                    "a route without a next hop counts as a blackhole today at %s" % use
                )

    def _neighbor(self, into, value, receiver):
        "match peer and match src-peer, by where the map is bound."
        value = {
            k.replace("src-peer-", "peer-"): v for k, v in _plain_keys(value).items()
        }
        if value.get("peer-local"):
            if self.places == {"default-originate"}:
                self._one_sender()
                into.put(into.cond, ("received-from", "this-router"), [None])
                return
            if "default-originate" in self.places and self.places <= set(
                policyplaces.OWN_ROUTES
            ):
                raise Refused("it is true for every route at one binding of the map")
            if self.places and self.places <= set(policyplaces.OWN_ROUTES):
                self.conv.result.note(
                    self.line(),
                    "route-map %s: match peer local is true for every route of %s"
                    % (self.name, ", ".join(sorted(self.places))),
                )
                return
            raise Refused("the routes of this router pass no such binding of the map")
        if not self.places:
            raise Refused("the map is bound nowhere: whose neighbor is meant")
        sending = self.places & set(policyplaces.SENDING)
        if receiver and sending and self.places - set(policyplaces.SENDING):
            raise Refused(
                "the receiver at one binding of the map, the sender at another"
            )
        word = "sent-to" if receiver and sending else "received-from"
        if word == "received-from":
            self._one_sender()
        address = value.get("peer-ipv4-address") or value.get("peer-ipv6-address")
        if address:
            if word == "sent-to":
                raise Refused(
                    "the address of a receiver matches no route today: write the group"
                )
            into.put(into.cond, (word, "address"), address)
            return
        name = value["peer-interface"]
        found = self.conv.neighbor_names(name)
        if len(found) != 1:
            raise Refused(
                "%s is %s"
                % (name, "no neighbor" if not found else "an interface and a group")
            )
        if word == "sent-to" and found == {"interface"}:
            raise Refused(
                "the interface of a receiver matches no route today: write the group"
            )
        into.put(into.cond, (word, found.pop()), name)

    def _match(self, into, name, identity, value):
        value = _plain_keys(value)
        self._guarded(into, name)
        cond = into.cond
        put = into.put
        listed = value.get("list-name")
        m = re.fullmatch(r"(ipv[46])-(next-hop-)?(prefix-list|address-list|list)", name)
        if m:
            family = m[1]
            if m[3] == "prefix-list":
                new = self.lists.prefix_list(family, listed)
            else:
                new = self.lists.access_list(family, listed, bool(m[2]))
            if m[2]:
                self._next_hop_asked(family, new)
            put(cond, ("next-hop", "prefix-list") if m[2] else ("prefix-list",), new)
        elif re.fullmatch(r"ipv[46]-next-hop-type", name):
            self._blackhole()
            put(cond, ("next-hop", "type"), "blackhole")
        elif name == "interface":
            if value["interface"] == "any" and self.uses:
                if {u.daemon for u in self.uses} == {"ZEBRA"}:
                    self.conv.result.note(
                        self.line(),
                        "route-map %s: match interface any is true for every route"
                        % self.name,
                    )
                    return
                raise Refused("the interface any")
            put(cond, ("next-hop", "interface"), value["interface"])
        elif name in ("ipv4-nexthop", "ipv6-nexthop"):
            address = ipaddress.ip_address(value[name.split("-")[0] + "-address"])
            if not int(address) or getattr(address, "ipv4_mapped", None):
                raise Refused("the next hop %s" % address)
            put(cond, ("next-hop", "address"), str(address))
        elif name in (
            "match-metric",
            "match-tag",
            "match-local-preference",
            "match-origin",
        ):
            leaf = name.split("-", 1)[1]
            put(cond, (leaf,), value[leaf])
        elif name in ("rpki", "rpki-extcommunity"):
            leaf = "rpki" if name == "rpki" else "rpki-extended-community"
            put(cond, (leaf,), value[name])
        elif name == "aspa":
            put(cond, ("aspa", "direction"), value["aspa-direction"])
            put(cond, ("aspa", "state"), value["aspa-state"])
        elif name == "source-vrf":
            put(cond, ("source-vrf",), self.conv.vrf_of(value["source-vrf"]))
        elif name in ("peer", "src-peer"):
            self._neighbor(into, value, name == "peer")
        elif name == "mac-address-list":
            put(cond, ("mac-list",), self.lists.mac_list(listed))
        elif name in ("ip-route-source", "ip-route-source-prefix-list"):
            if self.places & set(policyplaces.SENDING):
                raise Refused("the source of a route is its receiver there today")
            self._one_sender()
            find = (
                self.lists.prefix_list
                if name.endswith("prefix-list")
                else lambda f, n: self.lists.access_list(f, n, True)
            )
            put(cond, ("received-from", "prefix-list"), find("ipv4", listed))
        elif name == "as-path-list":
            put(cond, ("as-path", "list"), self.lists.as_path_list(listed))
        elif name == "match-as-path-count":
            put(cond, ("as-path", "max-length"), value["as-path-count"])
        elif name == "match-community-limit":
            put(cond, (COMMUNITY, "max-count"), value["community-limit"])
        elif name == "match-extcommunity-limit":
            put(cond, (EXTENDED, "max-count"), value["extcommunity-limit"])
        elif name in ("match-community", "match-large-community", "match-extcommunity"):
            self._communities(into, name, value["comm-list"])
        elif name == "match-alias":
            for leaf, new in self.lists.alias(value["alias"]).items():
                put(cond, (leaf,), new)
        elif name == "evpn-route-type":
            put(cond, ("evpn", "route-type"), [ROUTE_TYPE[value[name]]])
        elif name == "evpn-default-route":
            # the condition is on the prefix, not on the community of a gateway
            put(cond, ("evpn", "route-type"), ["ip-prefix"])
            put(cond, ("prefix-list",), self.lists.default_routes())
        elif name == "evpn-rd":
            put(
                cond,
                ("evpn", "route-distinguisher"),
                distinguisher(value["route-distinguisher"]),
            )
        elif name in (
            "evpn-l2vni",
            "evpn-l3vni",
            "evpn-rt2-mpls-label1",
            "evpn-rt2-mpls-label2",
            "evpn-rt5-mpls-label",
        ):
            put(cond, ("evpn", name[len("evpn-") :]), value[name])
        elif name == "match-vpn-dataplane":
            put(cond, ("vpn-dataplane",), value["vpn-dataplane"])
        elif name == "source-protocol":
            put(cond, ("protocol",), plain(value[name]))
        elif name == "source-instance":
            put(cond, ("protocol-instance",), value[name])
        elif name in ("ipv4-prefix-length", "ipv6-prefix-length"):
            put(cond, (name,), value[name])
        elif "multicast" in name:
            self._multicast(into, name, value)
        elif name in ("probability", "match-script"):
            raise Refused(policy.NOT_ANY_MORE % name.replace("match-", ""))
        else:
            raise Refused(NO_WORD % name)

    def _multicast(self, into, name, value):
        m = re.fullmatch(r"(ipv[46])-multicast-(source|group)(-prefix-list)?", name)
        if m is None:
            leaf = "source-interface" if "source" in name else "interface"
            into.put(
                into.cond, ("multicast", leaf), value.get(name) or value["interface"]
            )
            return
        (new,) = value.values()
        if m[3]:
            new = self.lists.prefix_list(m[1], new)
        into.put(into.cond, ("multicast", m[2] + (m[3] or "-address")), new)

    def _communities(self, into, name, value):
        kind = {
            "match-community": COMMUNITY,
            "match-large-community": LARGE,
            "match-extcommunity": EXTENDED,
        }[name]
        exact = value.get("comm-list-name-exact-match")
        any_ = value.get("comm-list-name-any")
        if exact and any_:
            raise Refused("exact-match beside any")
        how = "exact" if exact else "any" if any_ else "all"
        found = self.lists.condition(kind, value["comm-list-name"], how)
        if "policy" in found:
            if "policy" in into.cond:
                raise Refused("two lists with an order of their own in one entry")
            into.put(into.cond, ("policy",), found["policy"])
            return
        for leaf, new in found[kind].items():
            into.put(into.cond, (kind, leaf), new)

    # actions

    def _set(self, into, name, value):
        value = _plain_keys(value)
        act = into.action
        put = into.put
        simple = {
            "set-tag": "tag",
            "distance": "distance",
            "weight": "weight",
            "set-origin": "origin",
            "originator-id": "originator-id",
            "table": "table",
            "label-index": "label-index",
            "atomic-aggregate": "atomic-aggregate",
            "metric-type": "metric-type",
        }
        if name in simple:
            leaf = simple[name]
            put(act, (leaf,), value[leaf])
        elif name == "set-metric":
            self._metric(into, value)
        elif name == "set-min-metric":
            put(act, ("metric", "minimum"), value["min-metric"])
        elif name == "set-max-metric":
            put(act, ("metric", "maximum"), value["max-metric"])
        elif name == "set-sr-te-color":
            put(act, ("color",), _number(value["policy"]))
        elif name == "set-local-preference":
            self._local_preference(into, value["local-pref"])
        elif name == "aigp-metric":
            text = value["aigp-metric"]
            if re.fullmatch(r"\+\d+", text):
                raise Refused(
                    "it changes no route without the attribute, and aigp-metric add "
                    "gives it to every one"
                )
            new = "igp" if text == "igp-metric" else str(_number(text, 2**64 - 1))
            put(act, ("aigp-metric", "set"), new)
        elif name in (
            "ipv4-next-hop",
            "set-ipv4-nexthop",
            "ipv6-nexthop-global",
            "ipv6-peer-address",
            "ipv6-next-hop",
            "ipv6-prefer-global",
        ):
            self._next_hop(into, name, value)
        elif name in ("ipv4-vpn-address", "ipv6-vpn-address"):
            if self._works(into, name):
                put(act, ("vpn-export-next-hop",), value[name[:4] + "-address"])
        elif name.startswith("as-path-"):
            self._as_path(into, name[len("as-path-") :], value)
        elif "comm-list" in name:
            self._community_list(into, name, value)
        elif name in ("set-community", "set-large-community"):
            self._set_communities(into, name[len("set-") :], value)
        elif name == "set-extcommunity-none":
            if value["extcommunity-none"]:
                self._says_target()
                put(act, (EXTENDED, "remove", "all"), [None])
        elif name in (
            "set-extcommunity-rt",
            "set-extcommunity-soo",
            "set-extcommunity-nt",
            "set-extcommunity-color",
        ):
            which = {
                "rt": "route-target",
                "soo": "route-origin",
                "nt": "node-target",
                "color": "color",
            }[name.rsplit("-", 1)[1]]
            values = extended_words(which, value[name[len("set-") :]])
            for leaf, new in values_data(values).items():
                put(act, (EXTENDED, "add", leaf), new)
        elif name == "set-extcommunity-lb":
            self._bandwidth(into, value["extcommunity-lb"])
        elif name == "set-extcommunity-evpn-rmac":
            put(act, ("evpn", "router-mac"), value["extcommunity-evpn-rmac"])
        elif name in ("set-evpn-gateway-ip-ipv4", "set-evpn-gateway-ip-ipv6"):
            put(act, ("evpn", "gateway-ip"), value[name[len("set-") :]])
        elif name.startswith("set-evpn-"):
            put(act, ("evpn", name[len("set-evpn-") :]), value[name[len("set-") :]])
        elif name == "set-l3vpn-nexthop-encapsulation":
            put(act, ("l3vpn-encapsulation",), value["l3vpn-nexthop-encapsulation"])
        elif name == "aggregator":
            old = value["aggregator"]
            put(
                act, ("aggregator", "as-number"), _as_number(str(old["aggregator-asn"]))
            )
            put(act, ("aggregator", "address"), old["aggregator-address"])
        elif name == "forwarding-address":
            put(act, ("forwarding-address",), value["ipv6-address"])
        elif name == "src-address":
            (new,) = value.values()
            for use in self._asked(into.cond):
                if ("ipv6" in (use.family or "")) != (":" in new):
                    raise Refused("a source address of the other family at %s" % use)
            put(act, ("source-address",), new)
        else:
            raise Refused(NO_WORD % name)

    def _metric(self, into, value):
        words = {
            "use-round-trip-time": ("set", "round-trip-time"),
            "add-round-trip-time": ("add", "round-trip-time"),
            "subtract-round-trip-time": ("subtract", "round-trip-time"),
            "use-igp": ("set", "igp"),
            "use-aigp": ("set", "aigp"),
        }
        for leaf, new in words.items():
            if value.get(leaf):
                into.put(into.action, ("metric", new[0]), new[1])
        if "value" in value:
            igp = [u for u in self.uses if u.daemon in ("OSPF", "OSPF6")]
            if value["value"] == 0 and igp:
                raise Refused("0 is dropped by %s today and works afterwards" % igp[0])
            into.put(into.action, ("metric", "set"), value["value"])
        for leaf in ("add", "subtract"):
            if leaf + "-metric" in value:
                if not value[leaf + "-metric"]:
                    raise Refused("%s 0" % leaf)
                into.put(into.action, ("metric", leaf), value[leaf + "-metric"])

    def _not_sent(self):
        """Whether a local preference is for external neighbors alone, which
        do not get it. Refused where some bindings send it and some do not."""
        sent = [u for u in self.uses if u.place in policyplaces.SENT]
        if all(u.peer is False for u in sent):
            return False
        reads = any(
            c["condition"].endswith(":match-local-preference")
            for e in self.data["entry"]
            for c in e.get("match-condition", [])
        )
        why = "the map is bound at both kinds of neighbors, or at other places"
        if reads:
            why = "an entry asks for it"
        elif len(sent) == len(self.uses) and all(u.peer for u in sent):
            return True
        raise Refused(
            "a local preference is not sent to an external neighbor, and %s" % why
        )

    def _local_preference(self, into, text):
        if self._not_sent():
            self.conv.result.note(
                self.line(),
                "route-map %s: a local preference is not sent to an external neighbor"
                % self.name,
            )
            return
        m = re.fullmatch(r"([+-]?)(rtt|\d+)", text)
        if m is None:
            raise Refused("the local preference %r" % text)
        leaf = {"": "set", "+": "add", "-": "subtract"}[m[1]]
        new = "round-trip-time" if m[2] == "rtt" else _number(m[2])
        if m[1] and not new:
            raise Refused("%s 0" % leaf)
        into.put(into.action, ("local-preference", leaf), new)

    def _next_hop(self, into, name, value):
        act = into.action
        text = value.get("ipv4-nexthop", value.get("ipv4-address"))
        six = name.startswith("ipv6")
        word = None
        if name == "ipv6-peer-address":
            word = "peer-address" if value["preference"] else ""
        elif text in ("peer-address", "unchanged"):
            word = text
        if word == "" or (name == "ipv6-prefer-global" and not value["preference"]):
            return
        if not self._works(into, name):
            return
        if word == "peer-address" and not self._session_works(
            into, name, 6 if six else 4
        ):
            return
        if (
            name.startswith("ipv6-")
            and name != "ipv6-prefer-global"
            and any(
                u.place == "import-policy" and u.family not in policyfamilies.FLOWSPEC
                for u in self.uses
            )
        ):
            raise Refused(
                "the link-local next hop of the neighbor stays beside it today"
                if name != "ipv6-next-hop"
                else "the global next hop of the neighbor stays beside it today"
            )
        if word:
            if word == "peer-address":
                sending = self.places & set(policyplaces.SENDING)
                if sending and self.places - set(policyplaces.SENDING):
                    raise Refused("peer-address, bound for sending and for receiving")
                if not self.places:
                    raise Refused("peer-address, and the map is bound nowhere")
                word = "self" if sending else word
            into.put(act, ("next-hop", word), [None])
        elif name == "ipv6-nexthop-global":
            into.put(act, ("next-hop", "ipv6-global"), value["ipv6-address"])
        elif name == "ipv6-next-hop":
            into.put(act, ("next-hop", "ipv6-link-local"), value["ipv6-address"])
        elif name == "ipv6-prefer-global":
            if self.places - {"import-policy"}:
                raise Refused("it works on received routes alone today")
            into.put(act, ("next-hop", name), [None])
        else:
            into.put(
                act, ("next-hop", "ipv4-address"), str(ipaddress.IPv4Address(text))
            )

    def _as_path(self, into, what, value):
        act = into.action
        if what == "prepend":
            if "last-as" in value:
                into.put(act, ("as-path", "prepend", "last-as"), [None])
                into.put(act, ("as-path", "prepend", "repeat"), value["last-as"])
                return
            runs = []
            for word in value["prepend-as-path"].split():
                number = _as_number(word)
                if runs and runs[-1][0] == number:
                    runs[-1][1] += 1
                else:
                    runs.append([number, 1])
            if not runs:
                raise Refused("a prepend without an AS")
            if len(runs) == 1:
                new = {"as-number": runs[0][0]}
                if runs[0][1] > 1:
                    new["repeat"] = runs[0][1]
            else:
                new = {"sequence": []}
                for at, (number, count) in enumerate(runs, 1):
                    one = {"name": str(at), "as-number": number}
                    if count > 1:
                        one["repeat"] = count
                    new["sequence"].append(one)
            into.put(act, ("as-path", "prepend"), new)
            return
        own = policyplaces.MADE + policyplaces.ASKED_AS_OWN
        external = {u.place not in own and u.peer for u in self.uses}
        if external == {False}:
            self.conv.result.note(
                self.line(),
                "route-map %s: set as-path %s does nothing for an internal neighbor "
                "or a route of this router" % (self.name, what),
            )
            return
        if external != {True}:
            why = "the map is bound where that is not known"
            if not external:
                why = "the map is bound nowhere"
            elif True in external and False in external:
                why = "the map is bound at both kinds"
            raise Refused(SKIPS_IBGP % (what, why))
        words = value[what + "-as-path"].split()
        new = {}
        if words[:1] == ["as-path-access-list"]:
            new["list"] = self.lists.as_path_list(words[1], edits=True)
            words = words[2:]
        elif what == "exclude" and words == ["all"]:
            new["all"] = [None]
            words = []
        elif what == "replace" and words[:1] == ["any"]:
            new["any"] = [None]
            words = words[1:]
        elif what == "replace" and words:
            new["as-number"] = _as_number(words[0])
            words = words[1:]
        if what == "exclude" and words and not new:
            new["as-number"] = list(dict.fromkeys(_as_number(w) for w in words))
            words = []
        if what == "replace":
            new["with"] = _as_number(words.pop(0)) if words else "local-as"
        if words or not new:
            raise Refused("the text %r" % value[what + "-as-path"])
        into.put(act, ("as-path", what), new)

    def _community_list(self, into, name, value):
        (listed,) = value.values()
        kind = COMMUNITY
        if name.startswith("large"):
            kind = LARGE
        elif name.startswith("extended"):
            kind = EXTENDED
        if name.endswith("-delete"):
            off = self.lists.removed(kind, listed)
            if off is None:
                self.conv.result.note(
                    self.line(),
                    "route-map %s: %s %s takes nothing off" % (self.name, name, listed),
                )
                return
            for leaf, new in off.items():
                into.put(into.action, (kind, "remove", leaf), new)
            return
        word = "add" if name.endswith("-add") else "set"
        into.put(into.action, (kind, word, "list"), self.lists.given(listed))

    def _says_target(self):
        """Refuse the end of all extended communities as the only word of an
        export about route targets, which it is afterwards."""
        words = {
            c["action"].split(":", 1)[1]
            for e in self.data["entry"]
            for c in e.get("set-action", [])
        }
        if "vpn-leaking-export" in self.places and not words & {
            "set-extcommunity-rt",
            "extended-comm-list-delete",
        }:
            raise Refused("an export without a route target stays off today")

    def _set_communities(self, into, kind, value):
        if value.get(kind + "-none"):
            into.put(into.action, (kind, "remove", "all"), [None])
            return
        text = value.get(kind + "-string")
        if text is None:
            return
        read = community_words if kind == COMMUNITY else large_words
        values, additive = read(text)
        if not values:
            raise Refused("the text %r" % text)
        for leaf, new in values_data(values).items():
            into.put(into.action, (kind, "add" if additive else "set", leaf), new)

    def _bandwidth(self, into, value):
        path = (EXTENDED, "link-bandwidth")
        words = {
            "explicit-bandwidth": "value",
            "cumulative-bandwidth": "cumulative",
            "computed-bandwidth": "number-of-multipaths",
        }
        kind = plain(value["lb-type"])
        into.put(into.action, path + ("type",), words[kind])
        if kind == "explicit-bandwidth":
            if not value["bandwidth"]:
                raise Refused("the bandwidth 0")
            into.put(into.action, path + ("bandwidth",), value["bandwidth"])
        if value.get("two-octet-as-specific"):
            into.put(into.action, path + ("non-transitive",), [None])


# the next hop of BGP is in several fields
NEXT_HOP_ACTIONS = {
    "ipv4-next-hop",
    "set-ipv4-nexthop",
    "ipv6-next-hop",
    "ipv6-nexthop-global",
    "ipv6-peer-address",
    "ipv6-prefer-global",
    "ipv4-vpn-address",
    "ipv6-vpn-address",
}
NEXT_HOP_CONDITIONS = {
    "ipv4-next-hop-list",
    "ipv6-next-hop-list",
    "ipv4-next-hop-prefix-list",
    "ipv6-next-hop-prefix-list",
    "ipv4-next-hop-type",
    "ipv6-next-hop-type",
    "ipv4-nexthop",
    "ipv6-nexthop",
    "interface",
}
ENCAPSULATION = "set-l3vpn-nexthop-encapsulation"


def _actions(entry):
    "(clause, value) of each action of an entry of today, without modules."
    return [
        (c["action"].split(":", 1)[1], _plain_keys(c.get("rmap-set-action", {})))
        for c in entry.get("set-action", [])
    ]


def _goes_on(entry):
    "Whether a route goes on to the next entry behind this one, which took it."
    return entry["action"] == "permit" and entry.get("exit-policy") == "next"


def _ends_every_walk(entry):
    "Whether no route passes entry: it has no condition, and decides."
    return not entry.get("match-condition") and not _goes_on(entry)


def _conditions(entry):
    "The conditions of an entry of today, without modules."
    return {c["condition"].split(":", 1)[1] for c in entry.get("match-condition", [])}


def _reads_encapsulation(names):
    "Whether one of the clauses says or asks for a label, a VNI by VXLAN alone."
    return any(
        name == "match-vpn-dataplane"
        or re.fullmatch(r"(set-)?evpn-(l[23]vni|rt[25]-mpls-label\d?)", name)
        for name in names
    )


def _no_route_has(cond, action):
    """Refuse what the schema refuses: no route can have both of two conditions.
    The types of the EVPN routes that cond takes."""
    for key, what in (("next-hop", "next hop"), ("received-from", "neighbor")):
        if len(set(cond.get(key, {})) - {"interface"}) > 1 or (
            key == "received-from" and len(cond.get(key, {})) > 1
        ):
            raise Refused("two conditions on the %s in one entry" % what)
    if {"ipv4-prefix-length", "ipv6-prefix-length"} <= set(cond):
        raise Refused("two conditions on the prefix length in one entry")
    if {"ipv6-link-local", "ipv6-prefer-global"} <= set(action.get("next-hop", {})):
        raise Refused("a link-local next hop beside prefer-global in one entry")
    if "vpn-export-next-hop" in action and action.get("next-hop"):
        raise Refused("the next hop of an export into the VPN beside the next hop")
    evpn, change = cond.get("evpn", {}), action.get("evpn", {})
    if "gateway-ip" in change:
        other = "ipv4" if ":" in change["gateway-ip"] else "ipv6"
        if other + "-prefix-length" in cond:
            raise Refused(OTHER_GATEWAY)
    if evpn and cond.get("family", ["l2vpn-evpn"]) != ["l2vpn-evpn"]:
        raise Refused("no route is of the family that both conditions ask for")
    types = set(evpn.get("route-type", ROUTE_TYPES))
    asked = set(evpn) | ({"mac-list"} & set(cond))
    for leaves, have in (
        ({"mac-list", "rt2-mpls-label1", "rt2-mpls-label2"}, {"mac-ip"}),
        ({"rt5-mpls-label"}, {"ip-prefix"}),
        ({"l3vni"}, {"mac-ip", "ip-prefix"}),
        ({"l2vni"}, {"ethernet-ad", "mac-ip", "inclusive-multicast"}),
    ):
        if leaves & asked:
            types &= have
    if not types:
        raise Refused("no route is of the type that both conditions ask for")
    for leaf in sorted(change):
        if "route-type" in evpn and types - HAVE_FIELD[leaf]:
            raise Refused(
                "no route is of the type that %s changes and the entry asks for" % leaf
            )
    if {"l2vni", "rt2-mpls-label1"} <= set(change) or (
        "l3vni" in change and {"rt2-mpls-label2", "rt5-mpls-label"} & set(change)
    ):
        raise Refused("two changes of one label in one entry")
    path = action.get("as-path", {})
    if "all" in path.get("exclude", {}) and (
        "replace" in path or "last-as" in path.get("prepend", {})
    ):
        raise Refused("an AS of the path behind the exclude of all")
    return types


def _routes_alike(change, types, conditions):
    """The EVPN routes of types by the fields of change that they have, and the
    families of the prefixes that the conditions take: ({fields: [(type,
    family)]}, families)."""
    families = [
        family
        for family, other in (("ipv4", "ipv6"), ("ipv6", "ipv4"))
        if not {other + "-prefix-list", other + "-prefix-length"} & conditions
    ]
    gateway = "ipv6" if ":" in change.get("gateway-ip", "") else "ipv4"
    if "gateway-ip" in change and gateway not in families:
        raise Refused(OTHER_GATEWAY)
    alike = {}
    for kind in (t for t in ROUTE_TYPES if t in types):
        for family in families if kind == "ip-prefix" else (None,):
            fields = {leaf for leaf in change if kind in HAVE_FIELD[leaf]}
            if family != gateway:
                fields.discard("gateway-ip")
            alike.setdefault(frozenset(fields), []).append((kind, family))
    for leaf in sorted(set(change).difference(*alike)):
        raise Refused("no route that the entry asks for has the %s it changes" % leaf)
    return alike, families


def _said(routes, families, exact, fields):
    """The conditions that take routes, a list of (type, family), each with the
    words for the name of its entry. exact: and no other route."""
    kinds = list(dict.fromkeys(kind for kind, _ in routes))
    said = [family for kind, family in routes if kind == "ip-prefix"]
    if not exact or not said or (said == families and "gateway-ip" not in fields):
        return [(kinds, {"route-type": kinds})]
    kinds.remove("ip-prefix")
    asks = {"route-type": ["ip-prefix"], "ip-family": said[0]}
    out = [(["ip-prefix", said[0]], asks)]
    return ([(kinds, {"route-type": kinds})] if kinds else []) + out


def _is_address(action):
    "Whether an action on the next hop names an address, and no other word."
    name, value = action
    if name in ("ipv6-peer-address", "ipv6-prefer-global"):
        return name == "ipv6-prefer-global"
    return value.get("ipv4-nexthop") not in ("peer-address", "unchanged")


def distinguisher(text):
    "A route distinguisher of today as the typed one."
    m = re.fullmatch(r"([^:]+):(\d+)", text)
    if m is None:
        raise Refused("the route distinguisher %r" % text)
    if "." in m[1]:
        case, admin, top = "ipv4", str(ipaddress.IPv4Address(m[1])), 0xFFFF
    else:
        admin = _number(m[1])
        case, top = ("as2", 0xFFFFFFFF) if admin <= 0xFFFF else ("as4", 0xFFFF)
    return {case: {"administrator": admin, "assigned-number": _number(m[2], top)}}


def leaf_name(path, known):
    """The name of a leaf in the table of the places: a path without list
    positions, and a list as one."""
    names = [p for p in path if isinstance(p, str)]
    for end in range(len(names), 1, -1):
        if "/".join(names[:end]) in known:
            return "/".join(names[:end])
    return "/".join(names)


def _names(doc, kind):
    "The names of the objects of a kind that /policy of doc has."
    return {one["name"] for one in doc.get(TOP, {}).get(kind, [])}


class Conversion:
    "One configuration on its way to /policy."

    def __init__(self, head, doc, lines):
        self.result = Result()
        self.head = head
        self.doc = doc
        self.lines = lines
        self.rows, _ = oldformat.clause_table()
        self.refused, self.known = policyplaces.refused_leaves()
        self.lists = Lists(doc, lines, self.result)
        maps = doc.get(policy.RMAP, {}).get("route-map", [])
        names = {
            "route-map": {m["name"] for m in maps},
            "prefix-list": {n[1] for k, n in self.lists.old if k == "prefix-list"},
        }
        uses, unknown = policyplaces.section_uses(doc, lines)
        for line, path in unknown:
            self.result.refuse(line, "%s names a route-map in a place not known" % path)
        lines_uses, unknown = policyplaces.classic_uses(head, names)
        for line, text in unknown:
            why = "names a policy in a form not known"
            if policyplaces.CLASSIC_BGP.match(text):
                why = "BGP in the classic format: convert.py file converts it first"
            self.result.refuse(line, "%s: %s" % (text, why))
        # a line of a daemon can name what a run before has converted
        there = {
            "route-map": _names(doc, "policy-statement"),
            "prefix-list": _names(doc, "prefix-list"),
        }
        self.uses = [
            use
            for use in uses + lines_uses
            if use.name in names[use.kind] or use.name not in there[use.kind]
        ]
        self.leaks = policyplaces.leaks(doc)
        self.uses_of = {}
        for use in self.uses:
            if use.kind == "route-map":
                self.uses_of.setdefault(use.name, []).append(use)
                if use.name not in names["route-map"]:
                    self.result.refuse(use.line, UNDEFINED % ("route-map", use.name))
        self.maps = []
        for at, data in enumerate(maps):
            self._add_map(_plain_keys(data), ("lib", "route-map", at))

    def _add_map(self, data, path):
        """The map data as one policy, or as two where one place of it changes
        routes by it and another one only decides."""
        name = data["name"]
        uses = self.uses_of.get(name, [])
        decides = [
            use
            for use in uses
            if policyplaces.sites(use, self.head)[0][0] in policyplaces.DECIDING
        ]
        if not any(_actions(entry) for entry in data.get("entry", [])):
            decides = []
        others = [use for use in uses if use not in decides]
        if others or not decides:
            self.maps.append(Map(self, data, path, others))
        if not decides:
            return
        two = Map(self, data, path, decides)
        two.only_decides()
        if others:
            two.name += "-decides"
            for use in decides:
                use.new = two.name
        self.maps.append(two)

    def neighbor_names(self, name):
        "Whether name is an interface or a group of a neighbor: a set."
        found = set()

        def inside(node):
            if isinstance(node, list):
                for value in node:
                    inside(value)
            elif isinstance(node, dict):
                for key, value in node.items():
                    if plain(key) == "group" and isinstance(value, list):
                        if any(
                            isinstance(g, dict) and g.get("name") == name for g in value
                        ):
                            found.add("group")
                    if plain(key) == "interface-neighbor":
                        for entry in value:
                            if name in (entry.get("name"), entry.get("interface")):
                                found.add("interface")
                    inside(value)

        inside(self.doc)
        return found

    def vrf_of(self, linux):
        entries = [
            e["name"]
            for e in self.doc.get("frr-vrf:vrf", [])
            if model.linux_vrf(e) == linux
        ]
        if len(entries) != 1:
            raise Refused("no entry of /vrf has the Linux name %s" % linux)
        return entries[0]

    def _prefix_uses(self):
        "The prefix lists that a binding or a classic line names."
        renamed = {}
        for use in self.uses:
            if use.kind != "prefix-list":
                continue
            family = (use.family or "").split("-")[0]
            try:
                if "flowspec" in (use.family or ""):
                    raise Refused("a prefix list of flowspec is not built")
                if family not in ("ipv4", "ipv6"):
                    families = self.lists.families.get(("prefix-list", use.name), ())
                    if len(families) != 1:
                        raise Refused("the lists of both families under one name")
                    (family,) = families
                new = self.lists.prefix_list(family, use.name)
                if use.place in ("rp", "candidate"):
                    self._longest_first(family, use)
                renamed[(family, use.name)] = new
                if hasattr(use, "span"):
                    use.new = new
            except Refused as err:
                self.result.refuse(use.line, "%s: %s" % (use.place, err))
        return renamed

    def _longest_first(self, family, use):
        entries = self.lists.old[("prefix-list", (family, use.name))]["entry"]
        if use.place == "candidate" and any(e["action"] == "deny" for e in entries):
            raise Refused(
                "a deny in the list of a candidate is sent as a negative prefix"
            )
        nets = [
            ipaddress.ip_network(prefix_entry(e, family)["ip-prefix"])
            for e in entries
            if e["action"] == "permit"
        ]
        for at, net in enumerate(nets):
            for later in nets[at + 1 :]:
                if later != net and later.subnet_of(net):
                    raise Refused(
                        "%s stands before %s inside of it: the longest prefix decides"
                        % (net, later)
                    )

    def run(self):
        "The new (text before the section, document), or None when refused."
        renamed = self._prefix_uses()
        for one in self.maps:
            one.convert()
        self.lists.aliases()
        self.lists.rest()
        if self.result.refusals:
            return None
        self._taken()
        if self.result.refusals:
            return None
        doc = {
            k: copy.deepcopy(v)
            for k, v in self.doc.items()
            if k not in (policy.RMAP, policy.BGP_POLICY)
        }
        kept = [
            a
            for a in self.doc.get(policy.FILTER, {}).get("access-list", [])
            if a["type"] != "mac"
        ]
        doc.pop(policy.FILTER, None)
        for path in policyplaces.keep_reflected(doc):
            self.result.note(
                0, "%s: apply-outbound-set-actions false, as it was unset" % path
            )
        moved = {use.path: use.new for use in self.uses if use.path and use.new}
        doc = policyplaces.rebind(doc, renamed, moved)
        if kept:
            doc[policy.FILTER] = {"access-list": copy.deepcopy(kept)}
        tree = self.lists.tree.data()
        if tree:
            doc[TOP] = tree
        return self._head(), doc

    def _taken(self):
        """Refuse a file with a policy that a commit refuses where it is bound,
        whatever the reason: the last step, over what was made."""
        check = policycheck.Check(self.lists.tree.data())
        for use in self.uses:
            if use.kind != "route-map":
                continue
            for place, family in policyplaces.sites(use, self.head):
                try:
                    name = use.new or use.name
                    check.taken(place, family, name, use.peer is not False)
                except policycheck.NotTaken as err:
                    self.result.refuse(
                        use.line, "bound at %s %s: %s" % (place, family, err)
                    )

    def _head(self):
        lines = self.head.splitlines(True)
        for use in self.uses:
            new = use.new or use.name
            if new != use.name and not use.path:
                start, length = use.span
                raw = lines[use.line - 1]
                lines[use.line - 1] = raw[:start] + new + raw[start + length :]
        return "".join(lines)


def convert_text(text):
    """A file of today in the format with /policy: (new text or None, its
    Result). None when it is refused, the text itself when it holds
    nothing to convert."""
    head, body, lineno = conffile.split_text(text)
    if body is None:
        return text, Result()
    doc = classic.section_data(body, lineno)
    lines = policyplaces.section_lines(body, lineno)
    conv = Conversion(head, doc, lines)
    made = conv.run()
    if made is None:
        return None, conv.result
    head, new = made
    if new == doc and head == conv.head:
        return text, conv.result
    return conffile.with_section(head, new), conv.result
