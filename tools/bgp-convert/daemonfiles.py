# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The files of the daemons (zebra.conf, bgpd.conf, ...) as one configuration.

Each daemon read its own file. Now the router has one, frr.conf, and all
daemons read that. So the files are joined, in the order in which vtysh wrote
the daemons, and what they say about the same thing has to be the same: a
route-map or a list by its name, the log, the host's name, the passwords. Where
they contradict each other the files are refused, with both lines. No file wins.
"""

import os
import re

import classic
import conffile
import policy

# what comes first in one file for all, the others follow by their names
FIRST = ("mgmtd.conf", "zebra.conf", "staticd.conf")
NAME = re.compile(r"[a-z][a-z0-9]*d\.conf|zebra\.conf")
INTEGRATED = "frr.conf"

# a list or a map with entries, by the words before its name and the name
NAMED = re.compile(
    r"(route-map|(?:ip |ipv6 )?prefix-list|(?:ip |ipv6 |mac )?access-list"
    r"|bgp (?:community|large-community|extcommunity)-list(?: standard| expanded)?"
    r"|(?:bgp|ip) as-path access-list|key chain|nexthop-group) (\S+)( .*)?"
)
# a setting that a daemon had for itself, and the router has once
SETTING = re.compile(
    r"(?:no )?(hostname|domainname|log \S+|password|enable password|frr \S+"
    r"|service \S+|banner \S+|allow-reserved-ranges|agentx)( .*)?"
)
# how a line names a list or a map
ASKS = re.compile(
    r"(route-map|prefix-list|access-list|access-group|filter-list|distribute-list"
    r"|as-path|community|large-community|extcommunity|key-chain|key chain|address"
    r"|next-hop|route-source|prefix|call|nexthop-group)\b"
)

DIFFERENT = "%s says it in another way (line %d), and one file is for all daemons now"
NOT_THERE = (
    "%s has no such line, and it was read without this file: write the line there or "
    "move this file away"
)
ELSEWHERE = "%s is not in this file. %s has one, which the daemon would use now"
TWO_SECTIONS = "%s has a YANG section too, a configuration has one"


def names(entries):
    "Those of the names in a directory that are the file of a daemon, in order."
    found = [n for n in entries if NAME.fullmatch(n)]
    return sorted(
        found, key=lambda n: (n not in FIRST, FIRST.index(n) if n in FIRST else 0, n)
    )


class Joined:
    """The one text, where each line of it is from, (file, line number), and
    the refusals, (file, line number, the line, why)."""

    def __init__(self):
        self.lines = []
        self.origin = []
        self.refusals = []

    @property
    def text(self):
        return "".join(line + "\n" for line in self.lines)


def _blocks(lines):
    """The top-level commands of a file: [(line number, the command, [(line
    number, line) of it and what is below it])]."""
    out = []
    for lineno, raw in enumerate(lines, 1):
        line = " ".join(raw.split())
        if not line or line[0] in "!#" or line == "end":
            continue
        inside = raw[0].isspace() or line in ("exit", "exit-vrf")
        if out and not inside and out[-1][1].startswith("route-map "):
            inside = bool(policy.ENTRY_LINE.match(line))
        if out and inside:
            out[-1][2].append((lineno, raw))
        else:
            out.append((lineno, line, [(lineno, raw)]))
    return out


def _key(line):
    "What a top-level command is about, or None for one of no name."
    m = NAMED.fullmatch(line[3:] if line.startswith("no ") else line)
    if m:
        return m[1], m[2]
    m = SETTING.fullmatch(line)
    return (m[1],) if m else None


def _words(blocks):
    return [
        " ".join(raw.split())
        for _, _, lines in blocks
        for _, raw in lines
        if raw.strip() != "exit"
    ]


def join(files):
    "The Joined of files, [(name, text)]."
    out = Joined()
    # (the file, its commands) by what they are about
    held = {}
    # (the file, the line number) of each command, by its block
    said = {}
    single = set()
    section = None
    read = []
    for name, text in files:
        blocks = _blocks(classic.text_lines(text))
        read.append((name, text, blocks, _about(blocks)))
    for name, text, blocks, about in read:
        _elsewhere(out, name, blocks, about, read)
        _opposite(out, name, blocks, said)
        drop = set()
        alone = set()
        for key, some in about.items():
            before = held.setdefault(key, (name, some))
            if before[1] is some:
                continue
            if _words(before[1]) != _words(some):
                why = DIFFERENT % (before[0], before[1][0][0])
                out.refusals.append((name, some[0][0], some[0][1], why))
            drop.update(block[0] for block in some)
        for lineno, line, lines in blocks:
            # a command of one line that a file before has too
            if lineno in drop or (len(lines) == 1 and line in single):
                continue
            if len(lines) == 1:
                alone.add(line)
            for number, raw in lines:
                out.lines.append(raw)
                out.origin.append((name, number))
        single |= alone
        out.lines.append("!")
        out.origin.append((name, 0))
        _, body, divider = conffile.split_text(text)
        if body is None:
            continue
        if section:
            why = TWO_SECTIONS % section[0]
            out.refusals.append((name, divider, classic.DIVIDER, why))
        section = (name, body, divider)
    if section:
        name, body, divider = section
        for at, raw in enumerate([classic.DIVIDER] + body.splitlines()):
            out.lines.append(raw)
            out.origin.append((name, divider + at))
    return out


def _about(blocks):
    "The commands about a thing with a name, by it."
    out = {}
    for block in blocks:
        if _key(block[1]):
            out.setdefault(_key(block[1]), []).append(block)
    return out


def _said(blocks):
    "Each command as (its block or None, its words) with its line number and line."
    for _, line, lines in blocks:
        for lineno, raw in lines:
            words = " ".join(raw.split())
            if words[:1] not in ("", "!", "#") and words != "exit":
                yield (None if words == line else line, words), lineno, raw


def _opposite(out, name, blocks, said):
    """Refuse a command that a file before says with a "no", or without, and
    another description of one interface."""
    for (block, words), lineno, raw in _said(blocks):
        other = words[3:] if words.startswith("no ") else "no " + words
        key = (block, other)
        if block and words.startswith("description "):
            key = (block, "description")
        found = said.get(key)
        if found and found[0] != name and found[2] != words:
            why = DIFFERENT % found[:2]
            out.refusals.append((name, lineno, raw.strip(), why))
        if key[1] == "description":
            said.setdefault(key, (name, lineno, words))
        said.setdefault((block, words), (name, lineno, words))


def beside(integrated, files):
    """What the files of daemons, [(name, text)], say that integrated, the name
    and the text of frr.conf, does not: refusals as those of Joined."""
    name, text = integrated
    blocks = _blocks(classic.text_lines(text))
    there = {key for key, _, _ in _said(blocks)}
    about = _about(blocks)
    out = []
    for other, text in files:
        blocks = _blocks(classic.text_lines(text))
        named = _about(blocks)
        for key, some in named.items():
            if key in about and _words(some) != _words(about[key]):
                why = DIFFERENT % (name, about[key][0][0])
                out.append((other, some[0][0], some[0][1], why))
        for key, lineno, raw in _said(blocks):
            if key not in there and _key(key[0] or key[1]) not in about:
                out.append((other, lineno, raw.strip(), NOT_THERE % name))
        _, body, divider = conffile.split_text(text)
        if body is not None:
            out.append((other, divider, classic.DIVIDER, NOT_THERE % name))
    return out


def _elsewhere(out, name, blocks, about, read):
    """Refuse a line that names a map or a list which the daemon did not have,
    and which it would find in the one file."""
    own = {key[1] for key in about if key and len(key) == 2}
    others = {}
    for other, _, _, there in read:
        for key in there:
            if key and len(key) == 2 and key[1] not in own:
                others.setdefault(key[1], other)
    for _, _, lines in blocks:
        for lineno, raw in lines:
            words = raw.split()
            for at, word in enumerate(words):
                if word in others and ASKS.search(" ".join(words[:at])):
                    why = ELSEWHERE % (word, others[word])
                    out.refusals.append((name, lineno, raw.strip(), why))
                    break


def files_of(directory):
    "The files of the daemons in directory, [(name, text)]."
    out = []
    for name in names(os.listdir(directory)):
        with open(os.path.join(directory, name), encoding="utf-8") as f:
            out.append((name, f.read()))
    return out
