# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The policy lines of a run-time site as edits of the policy modules.

No daemon takes the text of route-maps, prefix-lists and access-lists:
mgmtd holds them in frr-route-map and frr-filter, and the lists of BGP
(as-path, community and large-community lists) in frr-bgp-policy when
bgpd runs in model mode. A classic bgpd keeps the text of its lists.

split() takes the policy lines out of a site's vtysh lines. State holds
a router's policy as model data, the start's first, and apply() moves it
on with a site's policy lines: the edits are the difference of the
modules before and after, deletes of the topmost nodes gone, then one
merge per module.

A positive line is read by policy.read(), so the forms taken are the
forms it maps. A line it does not map, and a no form without a rule here,
refuse the site.
"""

import copy
import re

import policy
import snippet

# The words of the lines of a route-map entry.
ENTRY_WORDS = {"match", "set", "call", "on-match", "description", "continue"}

ENTRY_OPEN = re.compile(r"route-map (\S+) (permit|deny) (\d+)")

BGP_LIST = re.compile(
    r"bgp (as-path access-list|community-list|large-community-list|"
    r"extcommunity-list|community alias|large-community alias)\b"
)

BGP_KINDS = (
    "as-path-list",
    "community-list",
    "large-community-list",
    "extended-community-list",
    "community-alias",
    "large-community-alias",
)

NO_RULE = "a policy no form the converter does not map"
EMPTY_WITH_REMARK = (
    "the last entry of a list with a remark removed: classic keeps the empty"
    " list, the model has no list without an entry"
)

# The key leaves of the lists of the policy modules.
KEYS = {
    "route-map": ("name",),
    "entry": ("sequence",),
    "match-condition": ("condition",),
    "set-action": ("action",),
    "access-list": ("type", "name"),
    "prefix-list": ("type", "name"),
    "as-path-list": ("name",),
    "community-list": ("name",),
    "large-community-list": ("name",),
    "extended-community-list": ("name",),
    "community-alias": ("global-admin", "local-admin"),
    "large-community-alias": ("global-admin", "local-data-1", "local-data-2"),
    "community": ("global-admin", "local-admin"),
    "large-community": ("global-admin", "local-data-1", "local-data-2"),
    # the values of route-target and route-origin
    "as2": ("global-admin", "local-admin"),
    "as4": ("global-admin", "local-admin"),
    "ipv4": ("global-admin", "local-admin"),
    "color": ("co-bits", "value"),
}


def _keys_of(name):
    if name not in KEYS:
        raise ValueError("list %s without known keys" % name)
    return KEYS[name]


def _body(words):
    return words[1:] if words[:1] == ["no"] else words


def is_policy(words, bgp_lists):
    """Whether a line (its words) is a top-level policy line. vtysh takes
    one at any node of the configuration: the nodes below do not know it."""
    body = _body(words)
    if body[:1] == ["route-map"]:
        # route-map vpn import|export is a line of a BGP family
        return len(body) >= 2 and not (
            len(body) >= 3 and body[1] == "vpn" and body[2] in ("import", "export")
        )
    if body[:2] in (["ip", "prefix-list"], ["ipv6", "prefix-list"]):
        return True
    if body[:1] == ["access-list"] or body[:2] == ["ipv6", "access-list"]:
        return True
    return bool(bgp_lists and BGP_LIST.match(" ".join(body)))


def split(lines, bgp_lists):
    """The policy lines of a site's vtysh lines and the rest: (ops, rest).
    ops: (entry, text), entry the line that opened the route-map entry a
    clause is in, None for a top-level line. rest: the other lines as
    given, the exit of an entry left out. bgp_lists: whether the lists of
    BGP are policy (a model bgpd) or BGP text (a classic one)."""
    ops, rest = [], []
    entry, config = None, False
    for raw in lines:
        text = raw.strip()
        if not text or text[0] in "!#":
            rest.append(raw)
            continue
        words = text.split()
        if words[0] in snippet.MODE_WORDS:
            entry = None
            config = words[0] != "end"
            rest.append(raw)
            continue
        if entry is not None:
            if _body(words)[:1] and _body(words)[0] in ENTRY_WORDS:
                ops.append((entry, text))
                continue
            entry = None
            if words in (["exit"], ["quit"]):
                continue
        if config and is_policy(words, bgp_lists):
            ops.append((None, text))
            if ENTRY_OPEN.fullmatch(text):
                entry = text
            continue
        rest.append(raw)
    return ops, rest


def has_policy(lines, bgp_lists):
    return bool(split(lines, bgp_lists)[0])


# ------------------------------------------------------------ the state


def objects_of(doc):
    """The policy objects of the modules' data: (kind, key) -> data."""
    out = {}
    for item in doc.get(policy.RMAP, {}).get("route-map", []):
        out[("route-map", item["name"])] = copy.deepcopy(item)
    for kind in ("prefix-list", "access-list"):
        for item in doc.get(policy.FILTER, {}).get(kind, []):
            out[(kind, (item["type"], item["name"]))] = copy.deepcopy(item)
    for kind in BGP_KINDS:
        for item in doc.get(policy.BGP_POLICY, {}).get(kind, []):
            key = tuple(item[k] for k in KEYS[kind])
            out[(kind, key[0] if len(key) == 1 else key)] = copy.deepcopy(item)
    return out


def document(objects):
    """The modules' data of the policy objects."""
    doc = {}
    for (kind, _), data in sorted(objects.items(), key=lambda i: str(i[0])):
        data = copy.deepcopy(data)
        if "entry" in data:
            data["entry"] = sorted(data["entry"], key=lambda e: e["sequence"])
        if kind == "route-map":
            module = policy.RMAP
        elif kind in ("prefix-list", "access-list"):
            module = policy.FILTER
        else:
            module = policy.BGP_POLICY
        doc.setdefault(module, {}).setdefault(kind, []).append(data)
    return doc


def _read_one(line, text, zebra_maps=()):
    """The one object policy.read() makes of line: (kind, key, data).
    Refused with the reader's reason, text the line of the site."""
    res = policy.read(line, "", zebra_maps=zebra_maps)
    if res.refusals:
        raise snippet.Refused(text, res.refusals[0][2])
    if len(res.objects) != 1:
        raise snippet.Refused(text, policy.UNMAPPED)
    (kind, key), obj = next(iter(res.objects.items()))
    return kind, key, obj.data


def _same_value(a, b):
    return {k: v for k, v in a.items() if k != "sequence"} == {
        k: v for k, v in b.items() if k != "sequence"
    }


def _by_key(nodes, leaf, value):
    return next((n for n in nodes if n.get(leaf) == value), None)


def _other_rules(nodes, leaf, identity):
    """The clauses of nodes whose classic rule is not that of identity."""
    rule = policy.classic_rule(identity)
    return [n for n in nodes if policy.classic_rule(n[leaf]) != rule]


class State:
    """The policy of one router as model data."""

    def __init__(self, doc=None, bgp_lists=True, zebra_maps=()):
        """zebra_maps: the route-maps zebra binds, whose match
        source-protocol from vtysh is zebra's clause."""
        self.zebra_maps = set(zebra_maps)
        self.objects = objects_of(doc or {})
        if not bgp_lists:
            self.objects = {
                k: v for k, v in self.objects.items() if k[0] not in BGP_KINDS
            }
        self.bgp_lists = bgp_lists

    def document(self):
        return document(self.objects)

    def apply(self, ops):
        """Apply a site's policy lines (split()'s ops): (edits, notes).
        Raises snippet.Refused for a line it cannot apply."""
        before = self.document()
        notes = []
        for entry, text in ops:
            if entry is None:
                self._top(text, notes)
            else:
                self._clause(entry, text, notes)
        return edits(before, self.document()), notes

    # ------------------------------------------------------- positive

    def _top(self, text, notes):
        words = text.split()
        if words[0] == "no":
            self._no_top(words[1:], text, notes)
            return
        kind, key, data = _read_one(text, text)
        if kind == "route-map":
            obj = self.objects.setdefault((kind, key), {"name": key})
            new = data["entry"][0]
            old = _by_key(obj.setdefault("entry", []), "sequence", new["sequence"])
            if old is None:
                obj["entry"].append(new)
            else:
                old["action"] = new["action"]
            return
        if kind.endswith("-alias"):
            # a later alias of the community replaces the earlier one
            self.objects[(kind, key)] = data
            return
        obj = self.objects.get((kind, key))
        if obj is None:
            obj = self.objects[(kind, key)] = {
                k: v for k, v in data.items() if k != "entry"
            }
        elif data.get("type", obj.get("type")) != obj.get("type"):
            raise snippet.Refused(
                text, "%s: standard and expanded under one name" % policy.UNMAPPED
            )
        if "remark" in data:
            obj["remark"] = data["remark"]
        entries = obj.setdefault("entry", [])
        for item in data.get("entry", []):
            if re.search(r" seq \d+ ", text):
                entries[:] = [e for e in entries if e["sequence"] != item["sequence"]]
            elif any(_same_value(e, item) for e in entries):
                notes.append("%s: there already" % text)
                continue
            else:
                item["sequence"] = max([e["sequence"] for e in entries] + [0]) + 5
            entries.append(item)

    def _entry(self, entry):
        m = ENTRY_OPEN.fullmatch(entry)
        obj = self.objects[("route-map", m[1])]
        return _by_key(obj["entry"], "sequence", int(m[3]))

    def _clause(self, entry, text, notes):
        data = self._entry(entry)
        words = text.split()
        if words[0] == "no":
            self._no_clause(entry, data, words[1:], text, notes)
            return
        _, _, read = _read_one("%s\n %s\n" % (entry, text), text, self.zebra_maps)
        new = read["entry"][0]
        for leaf in ("description", "call"):
            if leaf in new:
                data[leaf] = new[leaf]
        if "exit-policy" in new:
            data.pop("goto-value", None)
            data["exit-policy"] = new["exit-policy"]
            if "goto-value" in new:
                data["goto-value"] = new["goto-value"]
        for name, leaf in (("match-condition", "condition"), ("set-action", "action")):
            for node in new.get(name, []):
                nodes = data.setdefault(name, [])
                nodes[:] = _other_rules(nodes, leaf, node[leaf])
                nodes.append(node)

    # -------------------------------------------------------- no forms

    def _no_top(self, words, text, notes):
        """no route-map NAME [ACTION SEQ]: the map, or its entry of that
        sequence whatever its action. The no form of a list: the list, its
        remark, its entry of a seq, or its entry of the value given."""
        if words[:1] == ["route-map"]:
            m = re.fullmatch(r"route-map (\S+)(?: (?:permit|deny) (\d+))?", text[3:])
            if not m:
                raise snippet.Refused(text, NO_RULE)
            obj = self.objects.get(("route-map", m[1]))
            if obj is not None and m[2] is None:
                del self.objects[("route-map", m[1])]
                return
            old = obj and _by_key(obj.get("entry", []), "sequence", int(m[2]))
            if old is None:
                notes.append("%s: nothing to remove" % text)
                return
            obj["entry"].remove(old)
            return
        ref = _list_ref(words)
        if ref is None:
            raise snippet.Refused(text, NO_RULE)
        kind, key, rest, remark = ref
        obj = self.objects.get((kind, key))
        if obj is None:
            notes.append("%s: nothing to remove" % text)
            return
        entries = obj.get("entry", [])
        if not rest:
            del self.objects[(kind, key)]
            return
        self._no_list_part(obj, entries, rest, remark, text, notes)
        if entries or remark == rest[0]:
            return
        # classic deletes the list its last entry leaves (as_list_entry_delete(),
        # community_list_entry_delete(), prefix_list_entry_delete(),
        # access_list_delete() of lib/filter.c), the model has no list
        # without an entry
        if obj.get("remark") is not None:
            raise snippet.Refused(text, EMPTY_WITH_REMARK)
        del self.objects[(kind, key)]

    def _no_list_part(self, obj, entries, rest, remark, text, notes):
        """The remark or the entry the no form of a list names, taken out
        of obj."""
        if rest[0] == remark:
            if obj.pop("remark", None) is None:
                notes.append("%s: nothing to remove" % text)
        elif rest[0] == "seq" and len(rest) >= 2 and rest[1].isdigit():
            old = _by_key(entries, "sequence", int(rest[1]))
            if old is None:
                notes.append("%s: nothing to remove" % text)
            else:
                entries.remove(old)
        else:
            try:
                _, _, data = _read_one(text[3:], text)
            except snippet.Refused:
                raise snippet.Refused(text, NO_RULE)
            item = (data.get("entry") or [None])[0]
            if item is None:
                raise snippet.Refused(text, NO_RULE)
            old = next((e for e in entries if _same_value(e, item)), None)
            if old is None:
                notes.append("%s: nothing to remove" % text)
            else:
                entries.remove(old)

    def _no_clause(self, entry, data, words, text, notes):
        """The no form of a line of an entry: the leaf of description and
        call, both leaves of on-match and of continue, the condition or
        action of a match or set line with or without its value."""
        first = words[0]
        if first in ("description", "call", "on-match", "continue"):
            exits = ("on-match", "continue")
            leaves = ["exit-policy", "goto-value"] if first in exits else [first]
            removed = [leaf for leaf in leaves if data.pop(leaf, None) is not None]
            if not removed:
                notes.append("%s: nothing to undo" % text)
            return
        if first not in ("match", "set"):
            raise snippet.Refused(text, NO_RULE)
        found = _clause_key(entry, words)
        if found is None:
            raise snippet.Refused(text, NO_RULE)
        name, leaf, value = found
        nodes = data.get(name, [])
        left = _other_rules(nodes, leaf, value)
        if len(left) == len(nodes):
            notes.append("%s: nothing to undo" % text)
            return
        data[name] = left


# The values tried after a no form of a match or set line without its
# value, to find the clause it names by the reader's own patterns.
FILLERS = [
    "",
    "1",
    "X",
    "1:1",
    "1:1:1",
    "1.1.1.1",
    "type-1",
    "egp",
    "valid",
    "00:00:00:00:00:00",
]


def _clause_key(entry, words):
    """The clause a no form of a match or set line names: (list, key
    leaf, key value), None when no pattern of the reader takes it or
    several do. A form that the reader takes as it is and with a value
    after it ends in a keyword (no match ip address prefix-list): the
    clause with the value is the one it names."""
    as_is, filled = None, set()
    for filler in FILLERS:
        line = " ".join(words + ([filler] if filler else []))
        res = policy.read("%s\n %s\n" % (entry, line), "")
        if res.refusals or len(res.objects) != 1:
            continue
        new = next(iter(res.objects.values())).data["entry"][0]
        for name, leaf in (("match-condition", "condition"), ("set-action", "action")):
            if new.get(name):
                key = (name, leaf, new[name][0][leaf])
                if filler:
                    filled.add(key)
                else:
                    as_is = key
    if len(filled) == 1:
        return filled.pop()
    return as_is if not filled else None


def _list_ref(words):
    """The list a no form names: (kind, key, the words after its name, the
    word of its remark), None for no list form."""
    if words[:2] in (["ip", "prefix-list"], ["ipv6", "prefix-list"]):
        if len(words) >= 3:
            af = "ipv4" if words[0] == "ip" else "ipv6"
            return "prefix-list", (af, words[2]), words[3:], "description"
    elif words[:1] == ["access-list"] and len(words) >= 2:
        return "access-list", ("ipv4", words[1]), words[2:], "remark"
    elif words[:2] == ["ipv6", "access-list"] and len(words) >= 3:
        return "access-list", ("ipv6", words[2]), words[3:], "remark"
    elif words[:3] == ["bgp", "as-path", "access-list"] and len(words) >= 4:
        return "as-path-list", words[3], words[4:], None
    elif words[:2] in (
        ["bgp", "community-list"],
        ["bgp", "large-community-list"],
        ["bgp", "extcommunity-list"],
    ):
        rest = words[2:]
        if rest[:1] in (["standard"], ["expanded"]):
            rest = rest[1:]
        if rest:
            kind = policy.COMM_KINDS[words[1][: -len("-list")]]
            return kind, rest[0], rest[1:], None
    return None


# ------------------------------------------------------------- the diff


def edits(before, after):
    """The edits that take the policy modules from before to after:
    deletes of the topmost nodes gone (never a module's top container),
    then one merge per module."""
    fa = snippet.flatten(before, _keys_of)
    fb = snippet.flatten(after, _keys_of)
    kept = set()
    for path in fb:
        for i in range(1, len(path) + 1):
            kept.add(path[:i])
    gone = []
    for path in fa:
        if path in fb:
            continue
        top = path
        for i in range(len(path) - 1, 1, -1):
            if path[:i] in kept:
                break
            top = path[:i]
        if top not in gone:
            gone.append(top)
    out = [("delete", snippet._xpath(p), None) for p in reversed(gone)]
    merges = {}
    for path, value in fb.items():
        if snippet._same(fa, fb, path):
            continue
        module = path[0][0]
        tree = merges.setdefault(module, {})
        snippet._insert(tree, path, None if value is snippet.ENTRY else value)
    for module in sorted(merges, key=_module_order):
        out.append(("merge", "/" + module, merges[module]))
    return out


def _module_order(module):
    order = [policy.FILTER, policy.BGP_POLICY, policy.RMAP]
    return order.index(module) if module in order else len(order)
