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
import policyplaces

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
# what a list or a map is, by the words before its name where it is defined
KINDS = {
    "route-map": "route-map",
    "prefix-list": "ipv4 prefix-list",
    "ip prefix-list": "ipv4 prefix-list",
    "ipv6 prefix-list": "ipv6 prefix-list",
    "access-list": "ipv4 access-list",
    "ip access-list": "ipv4 access-list",
    "ipv6 access-list": "ipv6 access-list",
    "mac access-list": "mac access-list",
    "bgp community-list": "community-list",
    "bgp large-community-list": "large-community-list",
    "bgp extcommunity-list": "extended-community-list",
    "bgp as-path access-list": "as-path-list",
    "ip as-path access-list": "as-path-list",
    "key chain": "key-chain",
    "nexthop-group": "nexthop-group",
}
ANY = tuple(sorted(set(KINDS.values())))
# what a line asks for with the words in front of a name, the first one that
# fits. A kind of an address has the family of the line in front of it.
ASKS = [
    (re.compile(words + "$"), kinds)
    for words, kinds in (
        (r"\broute-map( vpn (import|export))?|\bcall", ("route-map",)),
        (r"\b(advertise|exist|unsuppress|suppress|table)-map", ("route-map",)),
        (r"\bmatch mac address", ("mac access-list",)),
        (r"\b(distribute|filter)-list prefix|\bprefix-list", ("prefix-list",)),
        (r"\b(group|register-accept)-list|\bneighbor-filter", ("prefix-list",)),
        (r"\bboundary oil", ("prefix-list",)),
        (r"\bfilter-list|\bmatch as-path|\bas-path-access-list", ("as-path-list",)),
        (
            r"\bmatch community|\bset comm-list( (delete|add|replace))?",
            ("community-list",),
        ),
        (
            r"\bmatch large-community|\bset large-comm-list( (delete|add|replace))?",
            ("large-community-list",),
        ),
        (
            r"\bmatch extcommunity|\bset extended-comm-list( (delete|add|replace))?",
            ("extended-community-list",),
        ),
        (r"\bmatch ip(v6)? (address|next-hop|route-source)", ("access-list",)),
        (r"\b(access|distribute|offset|export|import)-list", ("access-list",)),
        (r"\baccess-(class|group)|\bmulticast boundary", ("access-list",)),
        (r"\bsa-filter|\bspf prefix-priority \w+", ("access-list",)),
        (r"^distance \d+ \S+/\d+", ("access-list",)),
        (r"\b(label|discovery) .*\b(for|from|to)", ("access-list",)),
        (r"\bkey-?chain", ("key-chain",)),
        (r"\bnexthop-group", ("nexthop-group",)),
        (r"\bpbr-map", ()),
        (r"-(list|map|filter|chain)", ANY),
    )
]
# a leaf of a YANG section asks for what its name says
LEAVES = [
    (re.compile(name + "$"), kinds)
    for name, kinds in (
        (r"^(?!set-only-).*route-map", ("route-map",)),
        (r"prefix-list", ("prefix-list",)),
        (r"access-list(-name)?", ("access-list",)),
        (r"as-path-list", ("as-path-list",)),
        (r"key-chain", ("key-chain",)),
        (r"-list|-map|-filter-(in|out)", ANY),
    )
]
# the lists of a YANG section with something of a name, by the names on the way
HELD = {
    ("lib", "route-map"): "route-map",
    ("lib", "prefix-list"): "prefix-list",
    ("lib", "access-list"): "access-list",
    ("bgp-policy", "community-list"): "community-list",
    ("bgp-policy", "large-community-list"): "large-community-list",
    ("bgp-policy", "extended-community-list"): "extended-community-list",
    ("bgp-policy", "as-path-list"): "as-path-list",
    ("key-chains", "key-chain"): "key-chain",
    ("policy", "policy-statement"): "route-map",
    ("policy", "community-list"): "community-list",
    ("policy", "large-community-list"): "large-community-list",
    ("policy", "extended-community-list"): "extended-community-list",
    ("policy", "as-path-list"): "as-path-list",
    ("policy", "mac-list"): "mac access-list",
}
OF_A_FAMILY = ("prefix-list", "access-list")
FAMILIES = ("ipv4", "ipv6")
# text for people, in which a name asks for nothing
FOR_PEOPLE = re.compile(r"(no )?(description|banner|hostname|domainname)\b|.* remark ")

DIFFERENT = "%s says it in another way (line %d), and one file is for all daemons now"
NOT_THERE = (
    "%s has no such line, and it was read without this file: write the line there or "
    "move this file away"
)
ELSEWHERE = "%s is not in this file. %s has one, which the daemon would use now"
NO_FORM = "the YANG section is not in the form of its modules"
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
    names_of = [(one[0], _names(out, *one)) for one in read]
    for (name, text, blocks, about), (_, names) in zip(read, names_of):
        _elsewhere(out, name, names, names_of)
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


class _Names:
    """What a file has a name for, {(kind, name)}, and what it asks for,
    [(kinds, name, line number, line)], in its lines and in its section."""

    def __init__(self):
        self.held = set()
        self.asked = []


def _names(out, name, text, blocks, about):
    "The _Names of a file."
    names = _Names()
    for key in about:
        if len(key) == 2:
            kind = re.sub(" (standard|expanded)$", "", key[0])
            names.held.add((KINDS[kind], key[1]))
    for _, block, lines in blocks:
        family = _block_family(block)
        for lineno, raw in lines:
            words = raw.split()
            line = " ".join(words)
            if block.startswith("router bgp") and line.startswith("address-family "):
                family = {"ipv4": "ipv4", "ipv6": "ipv6"}.get(words[1])
            elif line == "exit-address-family":
                family = _block_family(block)
            # the line that a thing with a name begins with asks for none
            named = lineno == lines[0][0] and len(_key(block) or ()) == 2
            if named or FOR_PEOPLE.match(line):
                continue
            for at in range(1, len(words)):
                kinds = _asked(" ".join(words[:at]), family)
                if kinds:
                    names.asked.append((kinds, words[at], lineno, raw.strip()))
    _, body, divider = conffile.split_text(text)
    if body is not None:
        try:
            _section_names(names, body, divider)
        except classic.SectionError:
            # the section is refused where it is read as a whole
            pass
        except (AttributeError, KeyError, TypeError):
            out.refusals.append((name, divider, classic.DIVIDER, NO_FORM))
    return names


def _block_family(block):
    "The family of the addresses that the lines below a top-level command have."
    if re.match(r"router (ospf6|ripng|pim6)\b", block):
        return "ipv6"
    if re.match(r"router (bgp|ospf|rip|pim|eigrp)\b", block):
        return "ipv4"
    return None


def _kinds(kinds, family):
    "kinds with the family in front, or with each where it is not known."
    out = []
    for kind in kinds:
        if kind in OF_A_FAMILY:
            out += ["%s %s" % (f, kind) for f in ([family] if family else FAMILIES)]
        else:
            out.append(kind)
    return tuple(out)


def _asked(before, family):
    "The kinds that a line asks for by a name behind the words before."
    said = re.search(r"\b(ip|ipv6)\b", before)
    if said:
        family = "ipv6" if said[1] == "ipv6" else "ipv4"
    for words, kinds in ASKS:
        if words.search(before):
            return _kinds(kinds, family)
    return ()


def _section_names(names, body, divider):
    "Add what the YANG section of a file holds and asks for."
    doc = classic.section_data(body, divider)
    lines = policyplaces.section_lines(body, divider)
    text = body.splitlines()

    def ask(kinds, name, path):
        lineno = lines[path]
        names.asked.append((kinds, name, lineno, text[lineno - divider - 1].strip()))

    for module, top in doc.items():
        for kind, items in top.items() if isinstance(top, dict) else ():
            where = (policyplaces.plain(module), policyplaces.plain(kind))
            if where == ("policy", "prefix-list"):
                held = _kinds(("prefix-list",), None)
            elif where in HELD:
                held = (HELD[where],)
            else:
                continue
            for item in items:
                item = {policyplaces.plain(k): v for k, v in item.items()}
                if where[0] == "lib" and where[1] in OF_A_FAMILY:
                    held = ("%s %s" % (item["type"], where[1]),)
                names.held.update((kind, item["name"]) for kind in held)
    for at, item in enumerate(doc.get(policy.RMAP, {}).get("route-map", [])):
        for nth, entry in enumerate(item.get("entry", [])):
            path = ("lib", "route-map", at, "entry", nth)
            if "call" in entry:
                ask(("route-map",), entry["call"], path + ("call",))
            for clauses, leaf, value in (
                ("match-condition", "condition", "rmap-match-condition"),
                ("set-action", "action", "rmap-set-action"),
            ):
                for number, one in enumerate(entry.get(clauses, [])):
                    # pylint: disable=protected-access
                    ref = policy._clause_ref(one[leaf], one.get(value, {}))
                    if ref is None:
                        continue
                    kind, name = ref
                    if not isinstance(name, str):
                        kind, name = "%s %s" % (name[0], kind), name[1]
                    ask((kind,), name, path + (clauses, number))
    for path, value, _ in policyplaces.walk(doc):
        way = [one for one in path if isinstance(one, str)]
        if not way or way[0] in ("lib", "bgp-policy", "policy", "key-chains"):
            continue
        family = re.search(r"\bipv[46]\b", " ".join(way))
        for name, kinds in LEAVES:
            if isinstance(value, str) and name.search(way[-1]):
                ask(_kinds(kinds, family and family[0]), value, path)
                break


def _elsewhere(out, name, names, names_of):
    """Refuse a line that names a map or a list which the daemon did not have,
    and which it would find in the one file. Another thing of the same name is
    not the one that the line asks for."""
    others = {}
    for other, there in names_of:
        for one in there.held - names.held:
            others.setdefault(one, other)
    refused = set()
    for kinds, asked, lineno, line in names.asked:
        there = [others[k, asked] for k in kinds if (k, asked) in others]
        if there and lineno not in refused:
            refused.add(lineno)
            why = ELSEWHERE % (asked, there[0])
            out.refusals.append((name, lineno, line, why))


def files_of(directory):
    "The files of the daemons in directory, [(name, text)]."
    out = []
    for name in names(os.listdir(directory)):
        with open(os.path.join(directory, name), encoding="utf-8") as f:
            out.append((name, f.read()))
    return out
