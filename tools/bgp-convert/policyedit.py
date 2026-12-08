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

BGP_KINDS = ("as-path-list", "community-list", "large-community-list")

NO_RULE = "a policy no form the converter does not map"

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
    "community": ("global-admin", "local-admin"),
    "large-community": ("global-admin", "local-data-1", "local-data-2"),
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
            out[(kind, item["name"])] = copy.deepcopy(item)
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


def _read_one(line, text):
    """The one object policy.read() makes of line: (kind, key, data).
    Refused with the reader's reason, text the line of the site."""
    res = policy.read(line, "")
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


class State:
    """The policy of one router as model data."""

    def __init__(self, doc=None, bgp_lists=True):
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
        _, _, read = _read_one("%s\n %s\n" % (entry, text), text)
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
                old = _by_key(nodes, leaf, node[leaf])
                if old is not None:
                    nodes.remove(old)
                nodes.append(node)

    # -------------------------------------------------------- no forms

    def _no_top(self, words, text, notes):
        raise snippet.Refused(text, NO_RULE)

    def _no_clause(self, entry, data, words, text, notes):
        raise snippet.Refused(text, NO_RULE)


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
