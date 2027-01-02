# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A run-time snippet of classic configuration as model edits.

The classic state of a router is the sequence of BGP lines that made it,
each in its context (instance, family, interface), in the order they were
given: the start configuration first, then each snippet. Applying a
snippet appends its lines. A `no` form the reader takes as a value (a
boolean turned off, `no neighbor X shutdown`, `no neighbor X activate`) is
appended too. Any other `no` form removes the lines it undoes: the
neighbor's lines for a neighbor removed, the instance's lines for an
instance removed, else the lines that set what the positive form sets.
A `no` form that undoes nothing changes nothing, as in classic.

The model before and after is the reader and the emitter on the whole
sequence, the same path as a start configuration. The edits are their
difference: a delete of each node that is gone (the topmost one), then a
merge per module of what is new or changed.
"""

import ipaddress
import os
import re

import classic
import model

YANG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "yang")
YANG_FILES = ("frr-bgp.yang", "frr-services.yang", "frr-vrf.yang")

# Lines that switch vtysh's mode and that the reader does not take.
MODE_WORDS = {"configure", "conf", "config", "end"}

# First words of a top-level line that opens a block of another daemon:
# its `exit` returns to the configuration node, not out of it.
BLOCK_OPEN = {
    "interface",
    "int",
    "router",
    "vrf",
    "bfd",
    "line",
    "key",
    "route-map",
    "segment-routing",
    "affinity-map",
    "pbr-map",
    "nexthop-group",
    "l2vpn",
    "rpki",
    "bmp",
}
# Lines that open a block inside such a block (bfd peer, bfd profile).
SUB_OPEN = {"peer", "profile"}

FAMILY_WORDS = {}
for _words, _family in classic.FAMILIES.items():
    if _family not in FAMILY_WORDS or len(_words) == 2:
        FAMILY_WORDS[_family] = " ".join(_words)


class Refused(Exception):
    """A snippet line that cannot be applied: line and reason."""

    def __init__(self, line, reason):
        super().__init__("%s: %s" % (line, reason))
        self.line = line
        self.reason = reason


# ------------------------------------------------------------------ keys

_KEYS = None


def _imports(name):
    with open(os.path.join(YANG_DIR, name)) as f:
        text = f.read()
    return text, re.findall(r"^\s*import\s+(\S+)\s*\{", text, re.M)


def list_keys():
    """The key leaves of each list of the BGP and services modules and the
    modules they import from the tree: name -> set of key tuples (more
    than one when two lists of that name differ)."""
    global _KEYS
    if _KEYS is not None:
        return _KEYS
    keys, todo, seen = {}, list(YANG_FILES), set()
    while todo:
        name = todo.pop()
        if name in seen or not os.path.exists(os.path.join(YANG_DIR, name)):
            continue
        seen.add(name)
        text, imports = _imports(name)
        todo += [module + ".yang" for module in imports]
        lines = text.split("\n")
        for i, line in enumerate(lines):
            m = re.match(r"\s*list\s+(\S+)\s*\{", line)
            if not m:
                continue
            for nxt in lines[i + 1 : i + 40]:
                k = re.match(r'\s*key\s+"([^"]+)"', nxt)
                if k:
                    keys.setdefault(m.group(1), set()).add(tuple(k.group(1).split()))
                    break
                if re.match(r"\s*(list|container|leaf|leaf-list|uses)\s", nxt):
                    break
    _KEYS = keys
    return keys


def _keys_of(name):
    found = list_keys().get(name.split(":")[-1])
    if not found:
        raise ValueError("list %s without known keys" % name)
    if len(found) > 1:
        raise ValueError("list %s has keys %s" % (name, sorted(found)))
    return next(iter(found))


# ------------------------------------------------------------ the state


class Event:
    """One BGP line of the state. kind is "enter" (an instance entered,
    text None), "line" (a line in an instance) or "global" (a top-level
    BGP line, iface the interface block it is in, if any)."""

    def __init__(self, kind, inst, family, iface, text):
        self.kind = kind
        self.inst = inst
        self.family = family
        self.iface = iface
        self.text = text

    def same(self, other):
        return (self.kind, self.inst, self.family, self.iface, self.text) == (
            other.kind,
            other.inst,
            other.family,
            other.iface,
            other.text,
        )


class _Recorder(classic.Reader):
    """The classic reader, telling what it did with each line."""

    def __init__(self, headers):
        super().__init__()
        self.headers = headers
        self.events = []

    def feed(self, lineno, raw):
        """Feed one line: ("event", Event), ("kept", None), ("refused",
        reason) or ("none", None) for structure and comments."""
        text = raw.strip()
        bgp, refused, kept = (
            self.res.bgp_lines,
            len(self.res.refusals),
            len(self.res.kept),
        )
        super().feed(lineno, raw)
        if len(self.res.refusals) > refused:
            return "refused", self.res.refusals[refused][2]
        if len(self.res.kept) > kept:
            return "kept", None
        if self.res.bgp_lines == bgp:
            return "none", None
        words = text.split()
        if words[:2] == ["router", "bgp"]:
            key = (self.inst.kind, self.inst.name)
            self.headers.setdefault(key, text)
            event = Event("enter", key, None, None, None)
        elif words[0] in ("address-family", "exit-address-family", "exit", "quit"):
            return "none", None
        elif self.inst is not None:
            key = (self.inst.kind, self.inst.name)
            event = Event("line", key, self.family, None, text)
        else:
            event = Event("global", None, None, self.interface, text)
        self.events.append(event)
        return "event", event


def render(events, headers):
    """The classic text of a sequence of events."""
    out, inst, family = [], None, None

    def leave():
        # an exit inside a family only leaves the family
        if family is not None:
            out.append(" exit-address-family")
        out.append("exit")

    for ev in events:
        if ev.kind == "global":
            if inst is not None:
                leave()
                inst, family = None, None
            if ev.iface:
                out += ["interface " + ev.iface, " " + ev.text, "exit"]
            else:
                out.append(ev.text)
            continue
        if ev.inst != inst:
            if inst is not None:
                leave()
            out.append(headers[ev.inst])
            inst, family = ev.inst, None
        if ev.kind == "enter":
            continue
        if ev.family != family:
            if family is not None:
                out.append(" exit-address-family")
            if ev.family is not None:
                out.append(" address-family " + FAMILY_WORDS[ev.family])
            family = ev.family
        out.append("  " + ev.text if family else " " + ev.text)
    if inst is not None:
        leave()
    return "\n".join(out) + "\n"


def document(events, headers, committed=True, pins=None):
    """The model data of a sequence of events: (doc, refusals). committed:
    False for a state that only a comparison sees. pins: the RDs of import
    sources of the state before (model.source_rds())."""
    doc, refusals, _, _ = document_rds(events, headers, committed, pins)
    return doc, refusals


def document_rds(events, headers, committed=True, pins=None):
    """document() with what model.source_rds() returns: (doc, refusals,
    pins, notes)."""
    res = classic.read(render(events, headers), committed)
    if res.refusals:
        return None, res.refusals, pins, []
    doc, pins, notes = model.document_rds(res, pins)
    return doc, [], pins, notes


class Change:
    """What one snippet does on one router: the edits, and the non-BGP
    lines of the snippet, split at its first BGP line into what runs
    before the edits and what runs after them (vtysh lines, mode lines
    included)."""

    def __init__(self):
        self.edits = []
        self.before = []
        self.after = []
        self.after_config = False
        self.bgp_lines = 0
        self.notes = []
        self.positive = []  # the lines that set something


class State:
    """The classic BGP state of one router."""

    def __init__(self, text=""):
        self.headers = {}
        rec = _Recorder(self.headers)
        for lineno, raw in enumerate(classic.text_lines(text), 1):
            rec.feed(lineno, raw)
        self.events = rec.events
        start = classic.read(text)
        if start.refusals:
            lineno, line, reason, _ = start.refusals[0]
            raise Refused(line, reason)
        doc, refusals, pins, _ = document_rds(self.events, self.headers)
        if refusals or doc != model.document(start):
            raise Refused("", "the start configuration does not replay")
        self.doc = doc
        # the RDs written on import sources, kept while their instance is
        self.pins = pins

    # ------------------------------------------------------------ apply

    def _reader(self, ctx):
        """A reader that has read the state, at the context ctx (the
        snippet's lines that set its node)."""
        rec = _Recorder(self.headers)
        for raw in render(self.events, self.headers).splitlines():
            rec.feed(0, raw)
        rec._leave()
        rec.interface = None
        for raw in ctx:
            rec.feed(0, raw)
        rec.events = []
        return rec

    def apply(self, lines):
        """Apply a snippet (vtysh lines): a Change. The state moves on.
        Raises Refused for a line it cannot apply."""
        change = Change()
        before_doc = self.doc
        ctx = []  # the lines that set the reader's node: router bgp, family
        rec = self._reader(ctx)
        config, depth, seen_bgp = False, 0, False
        for raw in lines:
            text = raw.strip()
            if not text or text[0] in "!#":
                continue
            words = text.split()
            if seen_bgp and not change.after:
                change.after_config = config
            if words[0] in MODE_WORDS:
                (change.after if seen_bgp else change.before).append(text)
                config = words[0] != "end"
                if config is False:
                    rec._leave()
                    ctx, depth = [], 0
                continue
            if not config:
                (change.after if seen_bgp else change.before).append(text)
                continue
            if (
                words[0] in ("exit", "quit")
                and rec.inst is None
                and not rec.sink
                and not rec.broken
            ):
                if depth:
                    depth -= 1
                else:
                    config = False
                (change.after if seen_bgp else change.before).append(text)
                if rec.interface and not depth:
                    rec.interface = None
                continue
            if words[:3] == ["no", "router", "bgp"]:
                seen_bgp = True
                change.bgp_lines += 1
                self._remove_instance(words[3:], text, change)
                rec._leave()
                ctx = []
                rec = self._reader(ctx)
                continue
            what, detail = rec.feed(0, raw)
            if what == "kept":
                ctx = []
                if rec.inst is None and depth == 0 and words[0] in BLOCK_OPEN:
                    depth = 1
                elif depth == 1 and words[0] in SUB_OPEN:
                    depth = 2
                (change.after if seen_bgp else change.before).append(text)
                continue
            if what == "none":
                if words[0] in ("router", "address-family"):
                    seen_bgp = True
                    change.bgp_lines += 1
                    if words[0] == "router":
                        ctx = [text]
                    else:
                        ctx = ctx[:1] + [text]
                elif words[0] in ("exit-address-family",) or (
                    words[0] in ("exit", "quit") and len(ctx) == 2
                ):
                    ctx = ctx[:1]
                elif words[0] in ("exit", "quit"):
                    ctx = []
                continue
            seen_bgp = True
            change.bgp_lines += 1
            if what == "event":
                if detail.kind != "enter" and words[0] != "no":
                    change.positive.append(text)
                if detail.kind == "enter":
                    ctx, depth = [text], 0
                self.events.append(detail)
                continue
            # refused
            if words[0] != "no":
                raise Refused(text, detail)
            self._cancel(rec, words[1:], text, detail, change)
            rec = self._reader(ctx)
        doc, refusals, pins, notes = document_rds(
            self.events, self.headers, pins=self.pins
        )
        if refusals:
            lineno, line, reason, _ = refusals[0]
            raise Refused(line, reason)
        self.doc, self.pins = doc, pins
        change.notes += notes
        change.edits = edits(before_doc, doc)
        if change.positive and not change.edits:
            raise Refused(
                change.positive[0],
                "a line that changes nothing in the model (classic may keep "
                "how it was written)",
            )
        return change

    # ------------------------------------------------------------ no forms

    def _remove_instance(self, words, text, change):
        rec = _Recorder({})
        try:
            inst = rec._instance(words, 0)
        except classic.Refused as err:
            raise Refused(text, err.reason)
        key = (inst.kind, inst.name)
        if not any(ev.inst == key for ev in self.events):
            change.notes.append("%s: no such instance, nothing to remove" % text)
            return
        if key == ("base", None) and any(
            ev.inst not in (None, key) for ev in self.events
        ):
            raise Refused(text, "the base instance removed while others exist")
        if words and inst.asn != self._asn(key):
            raise Refused(text, "the instance has another AS")
        self.events = [ev for ev in self.events if ev.inst != key]

    def _asn(self, key):
        rec = _Recorder({})
        return rec._instance(self.headers[key].split()[2:], 0).asn

    def _cancel(self, rec, words, text, reason, change):
        """A `no` form the reader does not take as a value: remove the
        lines it undoes."""
        if rec.inst is None:
            # a top-level line of bgpd
            if words[0] not in ("bgp", "mpls"):
                raise Refused(text, reason)
            new = Event("global", None, None, rec.interface, " ".join(words))
        else:
            key = (rec.inst.kind, rec.inst.name)
            if words[0] == "neighbor" and len(words) >= 2:
                if self._cancel_neighbor(rec, key, words[1:], text, change):
                    return
            new = Event("line", key, rec.family, None, " ".join(words))
        removed = self._undone(new)
        if not removed:
            change.notes.append("%s: nothing to undo" % text)
        self.events = [ev for ev in self.events if not any(ev is r for r in removed)]

    def _cancel_neighbor(self, rec, key, words, text, change):
        """The `no neighbor` forms that remove a peer. True when handled."""
        peer_key, rest = _peer_key(words[0]), words[1:]
        peer = rec.inst.groups.get(peer_key) or rec.inst.peers.get(peer_key)
        removes = (
            not rest
            or rest[0] == "remote-as"
            or (rest[0] == "interface" and peer is not None and peer.kind != "neighbor")
            or rest[0] == "peer-group"
        )
        if not removes:
            if peer is None:
                change.notes.append("%s: no such neighbor, nothing to undo" % text)
                return True
            return False
        if peer is None:
            change.notes.append("%s: no such neighbor, nothing to remove" % text)
            return True
        if peer.kind == "peer-group":
            if rest not in ([], ["peer-group"]):
                raise Refused(text, "a remote-as removed from a peer-group")
            if any(p.group == peer_key for p in rec.inst.peers.values()):
                raise Refused(text, "a peer-group with members removed")
        elif rest[:1] == ["remote-as"] and peer.group:
            raise Refused(text, "a remote-as removed from a member of a peer-group")
        elif rest[:1] == ["peer-group"] and len(rest) == 2 and peer.group != rest[1]:
            raise Refused(text, "the neighbor is not in that peer-group")
        self.events = [
            ev
            for ev in self.events
            if not (
                ev.inst == key
                and ev.kind == "line"
                and _body(ev.text.split())[:1] == ["neighbor"]
                and _peer_key(_body(ev.text.split())[1]) == peer_key
            )
        ]
        return True

    def _undone(self, new):
        """The events of new's instance (or of the top level) that new,
        the positive form of a `no` line, undoes: those it begins (`no
        neighbor X timers` and `neighbor X timers 1 3`), and those that
        set a node it sets. Raises Refused for a line it would undo only
        in part (`no rt vpn both 1:2` of `rt vpn both 1:1 1:2`)."""
        fam = new.family or "ipv4-unicast"
        pwords = _canonical(_body(new.text.split()))
        mine = [
            ev
            for ev in self.events
            if ev.inst == new.inst
            and ev.kind == new.kind
            and (ev.family or "ipv4-unicast") == fam
            and ev.iface == new.iface
        ]
        removed = [
            ev
            for ev in mine
            if _canonical(_body(ev.text.split()))[: len(pwords)] == pwords
        ]
        # what the positive form sets, seen without the lines of its setting
        keylen = 3 if pwords[0] == "neighbor" else 2
        bare = [
            ev
            for ev in self.events
            if not (
                any(ev is m for m in mine)
                and _canonical(_body(ev.text.split()))[:keylen] == pwords[:keylen]
            )
        ]
        base, refusals = document(bare, self.headers, False, self.pins)
        with_new, refusals2 = document(bare + [new], self.headers, False, self.pins)
        if refusals or refusals2:
            return removed
        target = footprint(base, with_new)
        while target:
            left = [e for e in self.events if not any(e is r for r in removed)]
            now, _ = document(left, self.headers, False, self.pins)
            for ev in mine:
                if any(ev is r for r in removed):
                    continue
                without, refusals = document(
                    [e for e in left if e is not ev], self.headers, False, self.pins
                )
                if refusals:
                    continue
                fp = footprint(now, without)
                if fp & target:
                    if fp - target:
                        raise Refused(
                            "no " + new.text, "a no form that undoes a line in part"
                        )
                    removed.append(ev)
                    break
            else:
                break
        return removed


def _peer_key(word):
    try:
        return str(ipaddress.ip_address(word))
    except ValueError:
        return word


def _body(words):
    """A line's words without the no of a no form."""
    return words[1:] if words[:1] == ["no"] else words


def _canonical(words):
    if len(words) >= 2 and words[0] == "neighbor":
        return [words[0], _peer_key(words[1])] + words[2:]
    return list(words)


# ------------------------------------------------------------ the diff

ENTRY = object()


def flatten(doc, keys_of=None):
    """The nodes of a document: path -> value. A path is a tuple of
    (name, keys), keys None for a container or a leaf, a tuple of (leaf,
    value) for a list entry (whose value is ENTRY), (("." , value),) for a
    value of a leaf-list. keys_of: a list's name -> its key leaves, those
    of the BGP and services modules when not given."""
    keys_of = keys_of or _keys_of
    out = {}

    def walk(node, prefix):
        for name, value in node.items():
            if isinstance(value, dict) and value:
                walk(value, prefix + ((name, None),))
            elif (
                isinstance(value, list)
                and value
                and all(isinstance(v, dict) for v in value)
            ):
                names = keys_of(name)
                for entry in value:
                    kt = tuple((k, entry[k]) for k in names)
                    path = prefix + ((name, kt),)
                    out[path] = ENTRY
                    walk({k: v for k, v in entry.items() if k not in names}, path)
            elif isinstance(value, list) and value != [None]:
                for v in value:
                    out[prefix + ((name, ((".", v),)),)] = ENTRY
            else:
                out[prefix + ((name, None),)] = value

    walk(doc, ())
    return out


def footprint(a, b):
    """The topmost nodes that differ between two documents: a leaf whose
    value differs where its list entries are in both, or a list entry or
    leaf-list value that is in one only."""
    fa, fb = flatten(a), flatten(b)
    differ = {p for p in set(fa) | set(fb) if not _same(fa, fb, p)}
    return {p for p in differ if not any(p[:i] in differ for i in range(1, len(p)))}


MISSING = object()


def _same(fa, fb, path):
    va, vb = fa.get(path, MISSING), fb.get(path, MISSING)
    return va is vb or (type(va) is type(vb) and va == vb)


def _xpath(path):
    parts = []
    for name, kt in path:
        part = name
        for leaf, value in kt or ():
            value = _xvalue(value)
            quote = "'" if "'" not in value else '"'
            part += "[%s=%s%s%s]" % (leaf, quote, value, quote)
        parts.append(part)
    return "/" + "/".join(parts)


def _xvalue(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _insert(tree, path, value):
    node = tree
    for i, (name, kt) in enumerate(path):
        last = i == len(path) - 1
        if kt is None:
            if last:
                node[name] = value
            else:
                node = node.setdefault(name, {})
        elif kt[0][0] == ".":
            node.setdefault(name, []).append(kt[0][1])
        else:
            entries = node.setdefault(name, [])
            for entry in entries:
                if all(entry.get(k) == v for k, v in kt):
                    break
            else:
                entry = dict(kt)
                entries.append(entry)
            node = entry


def _gone(fa, fb):
    """The topmost nodes of fa that fb does not have: a container or list
    entry whose whole content is gone is one node. Only BGP's nodes go:
    the frr-bgp:bgp of a vrf entry is the highest node deleted in it, the
    entry stays, and the top frr-bgp:bgp is never deleted."""
    kept = set()
    for path in fb:
        for i in range(1, len(path) + 1):
            kept.add(path[:i])
    gone = []
    for path in fa:
        if path in fb:
            continue
        mount = max(i for i, (name, _) in enumerate(path) if ":" in name)
        if not path[mount][0].startswith("frr-bgp:"):
            continue
        # the bgp of a vrf entry is an instance and goes whole, the top
        # frr-bgp:bgp holds the views and all-instances and stays
        floor = mount + 1 if mount > 0 else 2
        top = path
        for i in range(len(path) - 1, floor - 1, -1):
            if path[:i] in kept:
                break
            top = path[:i]
        if top not in gone:
            gone.append(top)
    return gone


def edits(before, after):
    """The edits that take the model from before to after: (op, xpath,
    data) tuples, the deletes first, deepest node first, then one merge
    per module."""
    fa, fb = flatten(before), flatten(after)
    out = [("delete", _xpath(p), None) for p in reversed(_gone(fa, fb))]
    merges = {}
    for path, value in fb.items():
        if _same(fa, fb, path):
            continue
        module = path[0][0]
        _insert(merges.setdefault(module, {}), path, None if value is ENTRY else value)
    for module, tree in merges.items():
        out.append(("merge", "/" + module, tree))
    return out
