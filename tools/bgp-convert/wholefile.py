# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A whole stored configuration of an older version: every part of it that has
moved into the YANG section, one part behind the other, on the text that the
part before left.

A part never writes half of what it found. One refusal of any part refuses the
file, so nothing is written unless each part has passed. Each refusal and each
note has the line of the file it began with, not of the text in between.
"""

import bisect
import collections
import json
import re

import bfd
import classic
import conffile
import model
import policy
import policyplaces
import static
import system
import topolicy
import zebra

# what a part made of a text: the new one, or None where it changes nothing or
# refuses it, and the lines that it refuses or tells of, (number, line, why)
Step = collections.namedtuple("Step", "text refusals notes")

# a setting that the old daemon did not use either
WITHOUT_EFFECT = (bfd.AUTH_SBFD, bfd.SINGLE_HOP_TTL)
# an object of the policies, by which its line in the text is found
ENTRY = re.compile(r"route-map (\S+) entry (\d+): ")
LIST = re.compile(r"([a-z-]+-list) (\S+): ")


def _bgp(text):
    "BGP with its policies, the Ethernet segments and the VRRP groups."
    new, res = conffile.convert_text(text)
    notes = []
    for note in res.notes:
        lineno, said = note.split(": ", 1)
        line, _, why = said.partition(": ")
        notes.append((int(lineno), line, why))
    return Step(new, [r[:3] for r in res.refusals if not r[3]], notes)


def _lists(text):
    "The route-maps and lists of a file without BGP."
    res = policy.read(text, "")
    if not res.lines or res.refusals:
        return Step(None, res.refusals, [])
    head, doc = conffile.split_section(policy.without_lines(text, res.lines))
    doc = {k: v for k, v in (doc or {}).items() if k not in policy.MODULES}
    doc.update(policy.modules(res.objects))
    return Step(conffile.with_section(head, doc), [], [])


def _bfd(text):
    "The bfd block. It wants the section in the form that the parts write."
    head, body, divider = conffile.split_text(text)
    if body is not None and body.strip():
        section = classic.section_data(body, divider)
        lines = text.splitlines(True)[:divider]
        text = "".join(lines) + model.dumps(section) + "\n"
    new, res = bfd.convert_text(text)
    if not res.block:
        return Step(None, [], [])
    refusals, notes = list(res.refusals), list(res.notes)
    for one in res.unplaced:
        (notes if one[2] in WITHOUT_EFFECT else refusals).append(one)
    return Step(new, refusals, notes)


def _static(text):
    "The static routes."
    new, res = static.convert_text(text)
    if not res.hops:
        return Step(None, [], [])
    return Step(new, res.refusals + res.kept, [])


def _zebra(text):
    "The settings of zebra for the router and for each VRF."
    return Step(*zebra.convert_text(text), [])


def _system(text):
    "The host, the logging and the key chains."
    return Step(*system.convert_text(text), [])


def _policy(text):
    "The route-maps and lists of the section, and what binds them, to /policy."
    new, res = topolicy.convert_text(text)
    return Step(
        None if new == text else new,
        [(line, "", why) for line, why in res.refusals],
        [(line, "", why) for line, why in res.notes],
    )


# Look at what the parts before them wrote, and tell nothing true where one of
# those refused its lines.
LAST = "policies"
WAIT = "the policies are looked at when these lines are gone"

# In this order. BGP takes a section with nothing but policies and services in
# it, a static route reads the profiles of BFD, and the policies are asked for
# by the bindings that all parts before them wrote.
PARTS = (
    ("BGP, the profile, the segments and the virtual routers", _bgp),
    ("route-maps and lists", _lists),
    ("BFD", _bfd),
    ("static routes", _static),
    ("the settings of zebra", _zebra),
    ("the host, logging and key chains", _system),
    (LAST, _policy),
)


class Whole:
    """A file converted: the new text or None, the parts that changed it, and
    the refusals and notes as (the index of the line in the first text or None,
    the line, why)."""

    def __init__(self):
        self.text = None
        self.parts = []
        self.refusals = []
        self.notes = []


class _Begins:
    "Where the entries of the route-maps and the lists of a text begin."

    def __init__(self, lines):
        self.lines = [line.strip() for line in classic.text_lines("\n".join(lines))]
        self.entries, self.named = {}, {}
        for at, line in enumerate(self.lines):
            entry = re.fullmatch(r"route-map (\S+) (?:permit|deny) (\d+)", line)
            if entry:
                self.entries.setdefault((entry[1], entry[2]), at)
            for one in re.finditer(r"(?:list|standard|expanded)(?= (\S+))", line):
                self.named.setdefault(one[1], []).append(at)

    def find(self, why):
        "The index of the line that begins the entry or the list that why names."
        entry, one = ENTRY.match(why), LIST.match(why)
        if entry:
            return self.entries.get((entry[1], entry[2]))
        if not one:
            return None
        kind = {"as-path-list": "as-path access-list"}.get(one[1], one[1]) + " "
        there = (at for at in self.named.get(one[2], []) if kind in self.lines[at])
        return next(there, None)


# what tells the entries of one list of a section apart
KEYS = ("name", "type", "sequence", "address", "prefix", "afi-safi", "id", "interface")


def _entry(node):
    "The keys of an entry of a list, or the value that it is."
    if not isinstance(node, dict):
        return json.dumps(node)
    plain = {policyplaces.plain(k): v for k, v in node.items()}
    return tuple((k, json.dumps(plain[k])) for k in KEYS if k in plain)


def _pairs(old, new, before=(), now=()):
    """The nodes of new that old has too, by their paths in both: a member by
    its name, an entry of a list by its keys, for a part puts its own before,
    between or behind the others."""
    yield before, now
    if isinstance(old, dict) and isinstance(new, dict):
        # two modules have a "lib", and a member may lack the name of its own
        there = {policyplaces.plain(k): v for k, v in old.items()}
        there.update(old)
        for key, value in new.items():
            name = policyplaces.plain(key)
            key = key if key in there else name
            if key in there:
                yield from _pairs(there[key], value, before + (name,), now + (name,))
    elif isinstance(old, list) and isinstance(new, list):
        there = {}
        for at, value in enumerate(old):
            there.setdefault(_entry(value), []).append(at)
        for number, value in enumerate(new):
            same = there.get(_entry(value))
            if same:
                at = same.pop(0)
                yield from _pairs(old[at], value, before + (at,), now + (number,))


def _section_origin(old, new, origin):
    "Where the lines of the section new come from, which a part made of old."
    out = [None] * len(new.splitlines())
    try:
        both = json.loads(old), json.loads(new)
    except ValueError:
        return out
    lines, there = policyplaces.lines_of(new), policyplaces.lines_of(old)
    for before, now in _pairs(*both):
        at = lines[now] - 1
        if out[at] is None:
            out[at] = origin[there[before] - 1]
    return out


def _follow(old, new, origin):
    """Where the lines of new, a text that a part made of old, come from: a
    part takes lines out and leaves the others in their order. In a section
    that it changed a line comes from where the old one has the same thing."""
    (head, section, _), (now, changed, _) = map(conffile.split_text, (old, new))
    head, now = head.splitlines(), now.splitlines()
    places = {}
    for at, line in enumerate(head):
        places.setdefault(line, []).append(at)
    out = []
    last = -1
    for line in now:
        there = places.get(line, [])
        at = bisect.bisect_right(there, last)
        if at == len(there):
            # a line that the part wrote
            out.append(None)
            continue
        last = there[at]
        out.append(origin[last])
    out += [None] * (len(new.splitlines()) - len(out))
    if section is not None and changed is not None:
        count = len(section.splitlines())
        # the divider is the line before
        before = origin[len(origin) - count - 1 :]
        if section != changed:
            before[1:] = _section_origin(section, changed, before[1:])
        out[len(out) - len(before) :] = before
    return out


def convert_text(text):
    "The Whole of a text."
    whole = Whole()
    first = text.splitlines()
    origin = list(range(len(first)))
    now = text
    begins = None
    known = set()

    def said(found, kind):
        nonlocal begins
        for lineno, line, why in found:
            index = None
            if 0 < lineno <= len(origin):
                index = origin[lineno - 1]
            if not line and index is None:
                begins = begins or _Begins(first)
                index = begins.find(why)
            if index is not None:
                line = first[index].strip()
            if (id(kind), index, line, why) not in known:
                known.add((id(kind), index, line, why))
                kind.append((index, line, why))

    for name, part in PARTS:
        if name == LAST and whole.refusals:
            whole.notes.append((None, "", WAIT))
            break
        try:
            step = part(now)
        except classic.SectionError as err:
            step = Step(None, [(err.lineno, classic.DIVIDER, str(err))], [])
        said(step.refusals, whole.refusals)
        said(step.notes, whole.notes)
        if step.refusals or step.text is None or step.text == now:
            continue
        origin = _follow(now, step.text, origin)
        now = step.text
        whole.parts.append(name)
    if whole.refusals:
        whole.parts = []
    elif now != text:
        whole.text = now
    return whole
