# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The per-daemon configuration files of one router merged into one frr.conf.

A part is the text of one file before its YANG section. The parts follow
in the order of the daemons in tools/frrcommon.sh.in (ORDER): vtysh sends
each line of frr.conf to the daemons that have its command, so every
daemon gets the lines of its old file. The sections of the files become
one section at the end of the merged file (lib/model_driven.h), merged in
the same order: a list entry that two sections hold is one entry, a leaf
that two sections set to different values refuses the merge.

What a part loses:
- a file of comments only gives no part,
- `end`, `exit` and `quit` behind the last command of a file: in frr.conf
  an `exit` at the top level ends the read of the whole file, and the next
  part's first line leaves the node it would have closed,
- a global line (GLOBAL_LINES) that an earlier part holds already; the
  same command with another value in two parts refuses the merge.
"""

import json
import re

# tools/frrcommon.sh.in, DAEMONS
ORDER = (
    "mgmtd zebra bfdd bgpd ospfd ospf6d isisd pimd pim6d ldpd sharpd pbrd "
    "staticd fabricd vrrpd pathd"
).split()

DIVIDER = "yang-config json"
_DIVIDER = re.compile(r"^\s*yang-config\s+json(\s+replace)?\s*$")
_ENDS = re.compile(r"^\s*(end|exit|quit)\s*$")
# commands of the router as a whole: the word that names them, the rest is
# their value
GLOBAL_LINES = (
    "hostname",
    "password",
    "enable password",
    "frr version",
    "frr defaults",
)


class Refused(Exception):
    """A merge the script does not make: the reason is the message."""


def _is_comment(line):
    s = line.strip()
    return not s or s.startswith("!") or s.startswith("#")


def split_file(text):
    """The lines of a file's text before its section, and the section as a
    document (None without one)."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = _DIVIDER.match(line)
        if not m:
            continue
        if m.group(1):
            raise Refused("a section that replaces: %s" % line.strip())
        body = "\n".join(lines[i + 1 :])
        try:
            doc, end = json.JSONDecoder().raw_decode(body.lstrip())
        except ValueError as err:
            raise Refused("a section that is no JSON: %s" % err)
        if not comments_only(body.lstrip()[end:].splitlines()):
            raise Refused("lines behind the section")
        return lines[:i], doc
    return lines, None


def comments_only(lines):
    return all(_is_comment(l) for l in lines)


def trim_part(lines):
    """The lines of a part without the end of read lines behind its last
    command."""
    last = None
    for i, line in enumerate(lines):
        if not _is_comment(line) and not _ENDS.match(line):
            last = i
    if last is None:
        return []
    return [l for i, l in enumerate(lines) if i <= last or not _ENDS.match(l)]


def _global(line):
    """(command, value) of a global line, None for another line."""
    if line[:1].isspace():
        return None
    words = line.split()
    for cmd in GLOBAL_LINES:
        n = len(cmd.split())
        if words[:n] == cmd.split():
            return cmd, " ".join(words[n:])
    return None


def _parse_keys(text):
    """list name -> key leaves, of one YANG module's text."""
    keys = {}
    text = re.sub(r"//[^\n]*|/\*.*?\*/", "", text, flags=re.S)
    words = re.findall(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|[{};]|[^\s{};"\']+', text)
    depth_lists = []  # (depth inside the list, name) of the open lists
    depth = 0
    i = 0
    while i < len(words):
        w = words[i]
        if w == "{":
            depth += 1
        elif w == "}":
            depth -= 1
            while depth_lists and depth_lists[-1][0] > depth:
                depth_lists.pop()
        elif w == "list" and i + 2 < len(words) and words[i + 2] == "{":
            depth_lists.append((depth + 1, words[i + 1]))
        elif (
            w == "key"
            and i + 2 < len(words)
            and words[i + 2] == ";"
            and depth_lists
            and depth_lists[-1][0] == depth
        ):
            name = depth_lists[-1][1]
            keys.setdefault(name, set()).add(tuple(words[i + 1].strip("\"'").split()))
        i += 1
    return keys


def yang_keys(texts):
    """list name -> set of key tuples, over the texts of YANG modules."""
    keys = {}
    for text in texts:
        for name, ks in _parse_keys(text).items():
            keys.setdefault(name, set()).update(ks)
    return keys


def _local(name):
    return name.split(":", 1)[-1]


def _merge(into, other, keys, path):
    for member, value in other.items():
        where = path + "/" + member
        if member not in into:
            into[member] = value
            continue
        have = into[member]
        if isinstance(have, dict) and isinstance(value, dict):
            _merge(have, value, keys, where)
        elif isinstance(have, list) and isinstance(value, list):
            into[member] = _merge_list(have, value, keys, where)
        elif have != value:
            raise Refused(
                "%s set to %s and to %s" % (where, json.dumps(have), json.dumps(value))
            )


def _merge_list(have, value, keys, where):
    if not all(isinstance(e, dict) for e in have + value):
        return have + [e for e in value if e not in have]
    known = keys.get(_local(where.rsplit("/", 1)[-1]), set())
    if len(known) != 1:
        raise Refused("%s: list whose key the modules do not give once" % where)
    (key,) = known
    out = list(have)
    for entry in value:
        ident = tuple(entry.get(k) for k in key)
        match = [e for e in out if tuple(e.get(k) for k in key) == ident]
        if match:
            _merge(match[0], entry, keys, "%s[%s]" % (where, ",".join(map(str, ident))))
        else:
            out.append(entry)
    return out


def merge_sections(docs, keys):
    """One document of the documents, in their order."""
    out = {}
    for doc in docs:
        _merge(out, json.loads(json.dumps(doc)), keys, "")
    return out


def _bare(line):
    """Whether line is blank or a bare "!"."""
    return line.strip() in ("", "!")


def _strip_bare(lines):
    while lines and _bare(lines[0]):
        lines = lines[1:]
    while lines and _bare(lines[-1]):
        lines = lines[:-1]
    return lines


def merge(files, keys):
    """The text of frr.conf of files, a dict daemon -> file text. Raises
    Refused.

    The parts are separated by one "!". The comments in front of a file's
    section speak of the section: they move in front of the merged one."""
    unknown = sorted(set(files) - set(ORDER))
    if unknown:
        raise Refused(
            "files of daemons with no place in the order: %s" % ", ".join(unknown)
        )
    out = []
    seen = {}
    sections = []
    raw = []
    notes = []
    for daemon in ORDER:
        if daemon not in files:
            continue
        lines, doc = split_file(files[daemon])
        if doc is not None:
            sections.append(doc)
            raw.append(files[daemon].splitlines()[len(lines) + 1 :])
            last = max([i for i, l in enumerate(lines) if not _is_comment(l)] or [-1])
            for line in lines[last + 1 :]:
                if not _bare(line) and line not in notes:
                    notes.append(line)
            lines = lines[: last + 1]
        if comments_only(lines):
            continue
        part = []
        for line in trim_part(lines):
            g = _global(line) if line.strip() else None
            if g:
                if g[0] in seen:
                    if seen[g[0]] != g[1]:
                        raise Refused(
                            "%s %s and %s %s" % (g[0], seen[g[0]], g[0], g[1])
                        )
                    continue
                seen[g[0]] = g[1]
            part.append(line)
        if out:
            out.append("!")
        out.extend(_strip_bare(part))
    if sections:
        out.append("!")
        if notes:
            out.extend(notes + ["!"])
        out.append(DIVIDER)
        if len(sections) == 1:
            out.extend(raw[0])
        else:
            out.extend(
                json.dumps(merge_sections(sections, keys), indent=2).splitlines()
            )
    if not out:
        return None
    return "\n".join(out) + "\n"
