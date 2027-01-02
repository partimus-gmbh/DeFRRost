# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The examples of the manual that hold a routing policy (doc/user). Each is typed
in the order of its page and judged at its line "commit": by the schema and by
what the converter knows of the check of a commit. The lines behind a commit are
the refusal it gets. A table with an old line beside a new one says what the
converter makes of the old one.
"""

import glob
import json
import os
import re
import shutil
import subprocess
import sys
from xml.sax.saxutils import escape

import pytest

SRCDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(SRCDIR, "tools", "bgp-convert"))

import conffile  # noqa: E402
import policycheck  # noqa: E402
import policyplaces  # noqa: E402
import wholefile  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("yanglint") is None, reason="no yanglint")

DOC = os.path.join(SRCDIR, "doc", "user")
YANG = os.path.join(SRCDIR, "yang")
MODULES = ["cli", "policy", "vrf", "router", "services", "bgp"]
LINT = ["yanglint", "-p", YANG, "-p", os.path.join(YANG, "ietf")]
FILES = [os.path.join(YANG, "frr-%s.yang" % m) for m in MODULES]
# enough for the policies alone
POLICY = FILES[:3]

# what the pages say is there already
THERE = """
/configure vrf "default" type underlay
/configure vrf "default" bgp autonomous-system 64500
/configure vrf "default" bgp neighbor 198.51.100.2 remote-as 64501
/configure vrf "default" bgp neighbor 2001:db8:51::2 remote-as 64501
/configure vrf "default" bgp neighbor 203.0.113.9 remote-as 64999
/configure vrf "default" bgp neighbor 192.0.2.1 remote-as 64500
/configure vrf "blue" type tenant
/configure vrf "blue" bgp autonomous-system 64500
"""

# the lists that the lines of a table name, and the places its maps are bound at
LISTS = """hostname r1
ip prefix-list NETS seq 5 permit 192.0.2.0/24
ipv6 prefix-list NETS6 seq 5 permit 2001:db8::/32
access-list HOSTS seq 5 permit 192.0.2.0/24
bgp community-list standard ONE seq 5 permit 64500:1
bgp community-list standard ONE seq 10 permit 64500:2
bgp community-list standard BOTH seq 5 permit 64500:1 64500:2
bgp community-list expanded PATTERN seq 5 permit _64500:[0-9]+_
bgp large-community-list standard LARGE seq 5 permit 64500:1:1
bgp extcommunity-list standard EXT seq 5 permit rt 64500:1
bgp as-path access-list PATHS seq 5 permit _64501_
bgp community alias 64500:1 GOLD
mac access-list MACS seq 5 permit 00:00:5e:00:53:01
"""
# the same in the new words
NEW_LISTS = """prefix-list NETS prefix 192.0.2.0/24 exact
prefix-list NETS6 prefix 2001:db8::/32 exact
prefix-list HOSTS-acl prefix 192.0.2.0/24 orlonger
community-list ONE community 64500 1
community-list BOTH community 64500 1
community-regex-list PATTERN regular-expression "^64500:[0-9]+$"
large-community-list LARGE large-community 64500 1 1
extended-community-list EXT route-target as2 64500 1
as-path-list PATHS entry 5 action permit
as-path-list PATHS entry 5 regular-expression _64501_
mac-list MACS mac 00:00:5e:00:53:01
prefix-list default-routes prefix 0.0.0.0/0 exact
prefix-list default-routes prefix ::/0 exact
community-alias GOLD value community 64500 1"""
NEIGHBOR = """router bgp 64500
 no bgp default ipv4-unicast
 neighbor 198.51.100.2 remote-as %s
 address-family %s
  neighbor 198.51.100.2 activate
  neighbor 198.51.100.2 route-map M %s
 exit-address-family
exit
"""
NETWORK = """router bgp 64500
 address-family ipv4 unicast
  network 192.0.2.0/24 route-map M
 exit-address-family
exit
"""
LEAKING = """router bgp 64500
exit
router bgp 64500 vrf blue
 address-family ipv4 unicast
  rd vpn export 64500:1
  rt vpn both 64500:1
  label vpn export auto
  route-map vpn export M
  export vpn
 exit-address-family
exit
"""
BOUND = {
    "": "",
    "import-policy": NEIGHBOR % (64501, "ipv4 unicast", "in"),
    "export-policy": NEIGHBOR % (64501, "ipv4 unicast", "out"),
    "import-policy ipv6": NEIGHBOR % (64501, "ipv6 unicast", "in"),
    "export-policy ipv6": NEIGHBOR % (64501, "ipv6 unicast", "out"),
    "import-policy vpn": NEIGHBOR % (64500, "ipv4 vpn", "in"),
    "network": NETWORK,
    "vpn-leaking export-policy": LEAKING,
    "install-filter": "ip protocol ospf route-map M\n",
    "ospf": "router ospf\n redistribute static route-map M\nexit\n",
    "ospf6": "router ospf6\n redistribute static route-map M\nexit\n",
    "pim": "router pim\n join-filter route-map M\nexit\n",
}


# EVPN is in the section of a file and not in its lines
EVPN = {
    "address": "198.51.100.2",
    "remote-as": 64500,
    "address-family": {"l2vpn-evpn": {"import-route-map": "M"}},
}
SECTION = {
    "import-policy evpn": {
        "frr-vrf:vrf": [
            {
                "name": "default",
                "frr-bgp:bgp": {"autonomous-system": 64500, "neighbor": [EVPN]},
            }
        ]
    }
}


class Node:
    "A node of the schema."

    def __init__(self, name, module, keys=(), repeated=False):
        self.name, self.module = name, module
        self.keys, self.repeated = keys, repeated
        self.below, self.type = {}, None


@pytest.fixture(scope="module")
def schema():
    "The tree that yanglint prints, without its choices and cases."
    text = subprocess.run(
        LINT + ["-f", "tree"] + FILES, stdout=subprocess.PIPE, check=True
    ).stdout.decode()
    top = Node("configure", None)
    way = []
    module = None
    for line in text.splitlines():
        if line.startswith("module: "):
            module, way = line[8:], []
            continue
        m = re.match(
            r"([ |]*)\+--(?:rw|ro)? ?(:?\(?)([\w.:-]+)\)?([*?!]*)\s*(.*)", line
        )
        if not m:
            continue
        depth = len(m[1]) // 3
        above = way[depth - 1] if depth else top
        if m[2]:
            node = above
        else:
            prefix, _, name = m[3].rpartition(":")
            keys = re.match(r"\[(.*)\]", m[5])
            node = Node(
                name,
                prefix or (above.module if depth else module),
                keys[1].split() if keys else (),
                "*" in m[4],
            )
            if not keys and m[5]:
                node.type = m[5]
            above.below[name] = node
        way[depth:] = [node]
    return top


class Session:
    "The candidate, and the place that a line starts at."

    def __init__(self, schema):
        self.top = schema
        self.data = {}
        self.at = (schema, self.data)

    def type(self, line):
        words = [w.strip('"') for w in re.findall(r'"[^"]*"|[][]|[^][\s"]+', line)]
        if words[0] == "insert":
            self.insert(words[1:])
            return
        if words[0] == "delete":
            # an entry of a list, the one form that the pages use
            entries, key = self.walk(words[2:], True, move=False)
            del entries[key]
            return
        absolute = words[0] == "/configure"
        self.walk(words[absolute:], absolute)

    def walk(self, words, absolute, move=True):
        "To the end of words. The data around it and the key of it there."
        node, data = (self.top, self.data) if absolute else self.at
        here = None
        while words:
            assert words[0] in node.below, "%s has no %s" % (node.name, words[0])
            node, words = node.below[words[0]], words[1:]
            words = self.parts(node, words)
            if node.type:
                self.value(node, data, words)
                return None
            here = (data, node)
            if node.keys:
                keys, words = tuple(words[: len(node.keys)]), words[len(node.keys) :]
                assert len(keys) == len(node.keys), "%s needs its keys" % node.name
                here = (data.setdefault(node.name, {}), keys)
                data = here[0].setdefault(keys, {})
            else:
                data = data.setdefault(node.name, {})
                if "as2" in node.below and len(words) == 3:
                    kind = node.below[words[0]]
                    if not kind.keys:
                        # a container has one value, its leafs in one word
                        data.clear()
                        data[kind.name] = dict(zip(kind.below, words[1:]))
                        return None
        if move:
            self.at = (node, data)
        return here

    @staticmethod
    def parts(node, words):
        "The words with a value of several parts, 64500:100, as its parts."
        if not words or not re.match(r"[\d.*]+:[\d:]+$", words[0]):
            return words
        parts = words[0].split(":")
        if len(node.keys) == len(parts):
            return parts + words[1:]
        if "as2" not in node.below:
            return words
        if "." in parts[0]:
            return ["ipv4"] + parts + words[1:]
        return ["as2" if int(parts[0]) < 65536 else "as4"] + parts + words[1:]

    @staticmethod
    def value(node, data, words):
        if node.type == "empty":
            assert not words, "%s takes no value" % node.name
            words = [""]
        if words[0] == "[":
            assert node.repeated and words[-1] == "]", node.name
            data[node.name] = words[1:-1]
            return
        assert len(words) == 1, "%s takes one value: %s" % (node.name, words)
        if node.repeated:
            data.setdefault(node.name, []).append(words[0])
        else:
            data[node.name] = words[0]

    def insert(self, words):
        "PATH before ENTRY, the one form that the pages use"
        assert words[-2] == "before"
        entries, key = self.walk(words[1:-2], True, move=False)
        moved = entries.pop(key)
        rest = list(entries.items())
        entries.clear()
        for other, value in rest:
            if other == (words[-1],):
                entries[key] = moved
            entries[other] = value
        assert key in entries, "no entry %s" % words[-1]

    def xml(self, node=None, data=None, module=None):
        node, data = node or self.top, self.data if data is None else data
        out = []
        for name, value in data.items():
            child = node.below[name]
            start = name
            if child.module != module:
                start += ' xmlns="%s"' % NAMESPACES[child.module]
            if child.type:
                texts = [escape(v) for v in (value if child.repeated else [value])]
            elif child.keys:
                texts = [
                    self.xml(child, dict(zip(child.keys, keys), **one), child.module)
                    for keys, one in value.items()
                ]
            else:
                texts = [self.xml(child, value, child.module)]
            out += ["<%s>%s</%s>" % (start, text, name) for text in texts]
        return "".join(out)


def _namespaces():
    "By the name and by the prefix of a module, the tree has the one or the other."
    found = {}
    for path in FILES:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        words = r'^\s*%s\s+"?([^";\s]+)"?;'
        space = re.search(words % "namespace", text, re.M)[1]
        found[re.search(words % "prefix", text, re.M)[1]] = space
        found[os.path.basename(path)[:-5]] = space
    return found


NAMESPACES = _namespaces()


def commit(text, kind, tmp_path, files=None, how="config"):
    "The JSON of the data, and the refusal that it gets or None."
    path = tmp_path / ("candidate." + kind)
    path.write_text(text)
    done = subprocess.run(
        LINT + ["-t", how, "-f", "json"] + (files or FILES) + [str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        check=False,
    )
    if done.returncode:
        return None, done.stderr
    doc = json.loads(done.stdout)
    check = policycheck.Check(doc.get("frr-policy:policy", {}))
    for path, name, around in policyplaces.walk(doc):
        names = [p for p in path if isinstance(p, str)]
        if not re.search(r"(^|-)policy$|^all-protocols$", names[-1]):
            continue
        old = re.sub("policy$", "route-map", names[-1])
        # pylint: disable=protected-access
        place = policyplaces._place(tuple(names[:-1]) + (old,))
        if names[0] == "policy" or place is None:
            continue
        family = policyplaces._family(path) or policyplaces._table_family(around)
        outside = set(policyplaces.NEIGHBORS) & set(names) and (
            policyplaces.neighbor_says(path, around, policyplaces.external)
        )
        try:
            check.taken(place, family, name, bool(outside))
        except policycheck.NotTaken as err:
            return doc, str(err)
    return doc, None


def blocks(page):
    "The literal blocks of a page: (number of the first line, its lines)."
    with open(os.path.join(DOC, page), encoding="utf-8") as f:
        lines = f.read().splitlines()
    at = 0
    while at < len(lines):
        opens = lines[at].rstrip()
        at += 1
        directive = opens.lstrip().startswith("..")
        if ".. code-block::" not in opens and (directive or not opens.endswith("::")):
            continue
        margin = len(opens) - len(opens.lstrip(" *-"))
        block, first = [], None
        while at < len(lines):
            line = lines[at]
            if line.strip() and len(line) - len(line.lstrip()) <= margin:
                break
            if line.strip() and first is None:
                first = at + 1
            if first is not None:
                block.append(line)
            at += 1
        while block and not block[-1].strip():
            block.pop()
        if block:
            cut = min(len(b) - len(b.lstrip()) for b in block if b.strip())
            yield first, [b[cut:] for b in block]


def typed(block):
    "Whether a policy of this router is configured there, and none of an SR OS."
    text = "\n".join(block)
    return (
        re.match("(edit-config exclusive\n)?/configure ", text) is not None
        and "policy-options" not in text
        and re.search(r"/configure policy |policy \[?\"", text) is not None
    )


def pages():
    names = sorted(os.path.basename(p) for p in glob.glob(os.path.join(DOC, "*.rst")))
    return [n for n in names if any(typed(b) for _, b in blocks(n))]


def plain(lines):
    return re.sub(r"\s+", " ", " ".join(lines)).strip()


def said():
    "The reasons that the check of a commit and the schema give."
    text = ""
    for path in ("lib/policy_check.c", "yang/frr-policy.yang"):
        with open(os.path.join(SRCDIR, path), encoding="utf-8") as f:
            text += f.read()
    return re.sub(r"\s+", " ", text)


SAID = said()


def test_there_are_examples():
    "The two below run for nothing when the pages are not read as they are meant."
    assert {"policy.rst", "policy-rewrite.rst", "bgp.rst", "zebra.rst"} <= set(pages())
    assert len(rows()) > 100


@pytest.mark.parametrize("page", pages())
def test_the_examples_of_a_page(schema, tmp_path, page):
    session = Session(schema)
    for line in THERE.split("\n"):
        if line:
            session.type(line)
    doc = None
    for number, block in blocks(page):
        where = "%s:%d" % (page, number)
        if block[0] == "{" and "frr-policy:policy" in block[1]:
            shown = json.loads("\n".join(block))
            if len(shown) > 1:
                # a part of a configuration of its own, not what was typed before it
                _, why = commit(json.dumps(shown), "json", tmp_path, how="edit")
                assert why is None, "%s: %s" % (where, why)
                continue
            shown = shown["frr-policy:policy"]
            for kind, items in shown.items():
                assert all(i in doc["frr-policy:policy"][kind] for i in items), where
        if not typed(block):
            continue
        kept = Session(schema)
        kept.data = _copy(session.data)
        want = []
        if "commit" in block:
            at = block.index("commit")
            block, want = block[:at], block[at + 1 :]
            want = [w for w in want if w != "quit-config"]
        try:
            for line in block:
                if line.strip() and not line.startswith("edit-config "):
                    session.type(line)
        except AssertionError as err:
            raise AssertionError("%s: %s: %s" % (where, line, err)) from err
        made, why = commit(session.xml(), "xml", tmp_path)
        if not want:
            assert why is None, "%s: %s" % (where, why)
            doc = made
            continue
        assert why is not None, "%s is taken" % where
        reason = re.split(r'": |Error: ', plain(want))[-1]
        assert reason in SAID, "%s: nobody says: %s" % (where, reason)
        for entry in re.findall(r'entry "[^"]*"', plain(want)):
            assert entry in why, "%s: %s" % (where, why)
        # what follows is typed as if the refused lines were not there
        session = kept


def test_what_info_shows_is_what_was_typed(schema):
    "The block with braces behind the line that shows a policy."
    session, shown = Session(schema), 0
    for _, block in blocks("policy.rst"):
        if typed(block) and not shown:
            for line in block[: block.index("commit")]:
                session.type(line)
        if not re.match(r"entry \S+ \{$", block[0]):
            continue
        shown += 1
        name = '/configure policy policy-statement "CUSTOMER-IN"'
        again, way = Session(schema), []
        for line in block:
            line = line.strip()
            if line == "}":
                way.pop()
            elif line.endswith(" {"):
                way.append(line[:-2])
            else:
                again.type(" ".join([name] + way + [line]))
        policies = [s.data["policy"]["policy-statement"] for s in (session, again)]
        assert policies[0][("CUSTOMER-IN",)] == policies[1][("CUSTOMER-IN",)]
        assert again.xml()
    assert shown == 1


# where the lines of a daemon bind the policy behind the word route-map
DAEMONS = {
    "ospfd.rst": ("ospf-redistribute", "ipv4-unicast"),
    "ospf6d.rst": ("ospf6-redistribute", "ipv6-unicast"),
    "isisd.rst": ("isis-redistribute", "ipv4-unicast"),
    "pim.rst": ("multicast-filter", "ipv4-multicast"),
    "pimv6.rst": ("multicast-filter", "ipv6-multicast"),
}


@pytest.mark.parametrize("page", sorted(DAEMONS))
def test_a_line_of_a_daemon_names_a_policy_of_the_page(schema, tmp_path, page):
    session, lines = Session(schema), []
    for number, block in blocks(page):
        if typed(block):
            for line in block:
                if line.strip() and line != "commit":
                    session.type(line)
        else:
            named = [re.search(r" route-map (\S+)$", line) for line in block]
            lines += [(number, m[1]) for m in named if m]
    assert lines
    doc, why = commit(session.xml(), "xml", tmp_path, POLICY)
    assert why is None, why
    check = policycheck.Check(doc["frr-policy:policy"])
    for number, name in lines:
        try:
            check.taken(*DAEMONS[page], name)
        except policycheck.NotTaken as err:
            raise AssertionError("%s:%d: %s" % (page, number, err)) from err


def test_the_commands_about_policies_exist():
    "Of each command its words in front of the first variable or choice."
    known = subprocess.run(
        ["grep", "-rhoE", "--include=*.c", r'"[^"]*(show|clear|debug) [^"]*"']
        + [os.path.join(SRCDIR, d) for d in ("lib", "bgpd", "zebra")],
        stdout=subprocess.PIPE,
        universal_newlines=True,
        check=True,
    ).stdout
    asked = 0
    for path in glob.glob(os.path.join(DOC, "*.rst")):
        with open(path, encoding="utf-8") as f:
            text = f.read()
        for command in re.findall(
            r"(?:clicmd:: |``)((?:show|clear|debug) [^\n`]*)", text
        ):
            words = re.match(r"[a-z0-9 -]*(?![^\s])", command)[0].strip()
            if not re.search(r"route-?map|(prefix|access|community)-list", words):
                continue
            asked += 1
            assert re.search(
                r'["\] ]%s[ "]' % re.escape(words), known
            ), "%s: no command %s" % (os.path.basename(path), words)
    assert asked > 20


def _copy(data):
    if isinstance(data, dict):
        return {k: _copy(v) for k, v in data.items()}
    return list(data) if isinstance(data, list) else data


def rows():
    """The rows of the tables of the page of rewrites: (line, where the map is
    bound, old lines, new lines). The new ones are None where the converter
    stops."""
    page = "policy-rewrite.rst"
    with open(os.path.join(DOC, page), encoding="utf-8") as f:
        lines = f.read().splitlines()
    found = dict(blocks(page))
    bound = [
        (at, m[1])
        for at, line in enumerate(lines, 1)
        for m in [re.match(r"\.\. bound: (.*)", line)]
        if m
    ]
    out = []
    for at, block in found.items():
        head = at - 1
        while head and not lines[head - 1].strip():
            head -= 1
        if lines[head - 1].lstrip().startswith("* - ::"):
            place = [p for n, p in bound if n < at][-1]
            out.append([at, place, block, None])
        elif lines[head - 1].lstrip().startswith("- ::"):
            out[-1][3] = block
    return out


def converted(text, place):
    "What the converter makes of the policies of a text, and why it stops."
    if place in SECTION:
        text = conffile.with_section(text, SECTION[place])
    else:
        text += BOUND[place]
    whole = wholefile.convert_text(text)
    if whole.text is None:
        return None, " ".join(why for _, _, why in whole.refusals)
    _, doc = conffile.split_section(whole.text)
    return doc["frr-policy:policy"], None


@pytest.mark.parametrize("row", rows(), ids=lambda r: "%d-%s" % (r[0], r[2][0]))
def test_a_row_of_the_rewrites(schema, tmp_path, row):
    _, place, old, new = row
    session = Session(schema)
    if place == "whole":
        text = "hostname r1\n" + "\n".join(old) + "\n"
        made, why = converted(text, "import-policy" if "match" in text else "")
        for line in new:
            session.type(line)
        doc, _ = commit(session.xml(), "xml", tmp_path, POLICY)
        assert made == doc["frr-policy:policy"], why
        return
    stops = place.startswith("stops ")
    text = LISTS + "route-map M permit 10\n %s\nexit\n" % "\n ".join(old)
    made, why = converted(text, place.replace("stops ", ""))
    assert (made is None) == stops, why
    if new is None:
        return
    for line in NEW_LISTS.split("\n"):
        session.type("/configure policy " + line)
    session.type('/configure policy policy-statement "M" entry "10"')
    here = session.at
    session.type("action type accept")
    for line in new:
        session.at = here
        session.type(line)
    doc, why = commit(session.xml(), "xml", tmp_path, POLICY)
    assert doc is not None, why
    if made:
        assert doc["frr-policy:policy"]["policy-statement"][0]["entry"] == [
            e for s in made["policy-statement"] if s["name"] == "M" for e in s["entry"]
        ]
