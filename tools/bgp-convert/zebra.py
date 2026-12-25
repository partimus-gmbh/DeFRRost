# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
zebra's router wide classic commands of a configuration file to frr-router
(yang/frr-router.yang). The commands at the top level of the text (and the
lines of a "pseudowire" block) leave the text and come back as the member
"frr-router:router" of the YANG section at the end of the file, the rest
of the file byte for byte as it was. A file that has no such command is
left as it is.

zebra's settings of a VRF ("ip router-id", "ip protocol", "ip nht ...",
"mpls fec nexthop-resolution"), in a VRF block, at the top level for the
default VRF or with their vrf keyword, go into the router of the l3vpn of
their VRF in the section: the l3vpn whose vrf, else whose name, is the
VRF, else one made with only the VRF's name. The VRF block stays with its
other lines.

What stays: "debug zebra" lines and everything inside another block (an
interface's) or of another daemon. A command frr-router has no node for
("ptm-enable") refuses the file, with its line and the reason.
"""

import json
import re

import classic
import conffile
import model

TOP = "frr-router:router"
NOTE = "!\n! zebra's router wide settings are in the tree below.\n!\n"
VRF_NOTE = (
    "!\n! zebra's settings of the router and of its VRFs are in the tree below.\n!\n"
)
NO_NODE = "frr-router has no node for this command"
TWICE = "frr-router is set twice by this file"
IN_SECTION = "the YANG section of the file holds frr-router already"
VRF_NAME = "an l3vpn cannot name a VRF of more than 15 characters"
TABLE_RANGE = "only the default VRF has a table range"
SERVICES = "frr-services:services"

LABEL = r"(\d+|explicit-null|implicit-null)"
ADDR = r"([0-9a-fA-F.:]+)"


def _label(text):
    return int(text) if text.isdigit() else text


def _put(doc, path, value):
    "Set doc[path...] to value: False when a different value is there."
    node = doc
    for word in path[:-1]:
        node = node.setdefault(word, {})
    if path[-1] in node and node[path[-1]] != value:
        return False
    node[path[-1]] = value
    return True


def _entry(doc, path, key, keyvalue):
    "The entry of the list at path whose key is keyvalue, made if missing."
    node = doc
    for word in path[:-1]:
        node = node.setdefault(word, {})
    entries = node.setdefault(path[-1], [])
    for entry in entries:
        if all(entry.get(k) == v for k, v in zip(key, keyvalue)):
            return entry
    entry = dict(zip(key, keyvalue))
    entries.append(entry)
    return entry


def _flag(path):
    "A rule for a command whose 'no' form sets false."
    return lambda doc, m: _put(doc, path, not m.group(1))


def _number(path):
    return lambda doc, m: _put(doc, path, int(m.group(1)))


def _import(doc, m):
    family = "ipv4" if not m.group(1) else "ipv6"
    entry = _entry(
        doc,
        ["rib", "kernel-table-import"],
        ("afi-safi", "table-id"),
        ("%s-%s" % (family, "multicast" if m.group(3) else "unicast"), int(m.group(2))),
    )
    if m.group(4):
        entry["distance"] = int(m.group(4))
    if m.group(5):
        entry["route-map"] = m.group(5)
    return True


def _resilience(doc, m):
    return _put(
        doc,
        ["nexthop-group", "resilience"],
        {
            "buckets": int(m.group(1)),
            "idle-timer": int(m.group(2)),
            "unbalanced-timer": int(m.group(3)),
        },
    )


def _batch(doc, m):
    return _put(
        doc,
        ["kernel", "netlink-batch"],
        {"size": int(m.group(1)), "send-threshold": int(m.group(2))},
    )


def _block(name):
    return lambda doc, m: _put(
        doc, ["mpls", name], {"start": int(m.group(1)), "end": int(m.group(2))}
    )


def _lsp(doc, m):
    lsp = _entry(doc, ["mpls", "static-lsp"], ("in-label",), (int(m.group(1)),))
    hops = lsp.setdefault("next-hop", [])
    hops.append({"address": m.group(2), "out-label": _label(m.group(3))})
    return True


def _bind(doc, m):
    entry = _entry(doc, ["mpls", "fec-binding"], ("prefix",), (m.group(1),))
    entry["label"] = _label(m.group(2))
    return True


def _fpm_server(doc, m):
    server = {"address": m.group(1)}
    if m.group(2):
        server["port"] = int(m.group(2))
    return _put(doc, ["fpm", "server"], server)


def _table_range(doc, m):
    return _put(
        doc,
        ["table-manager", "range"],
        {"start": int(m.group(1)), "end": int(m.group(2))},
    )


# (pattern of a whole top-level line, rule): a rule changes the document,
# False when the line contradicts what is there
RULES = [
    (r"(no )?ip forwarding", _flag(["forwarding", "ipv4"])),
    (r"(no )?ipv6 forwarding", _flag(["forwarding", "ipv6"])),
    (r"zebra work-queue (\d+)", _number(["rib", "work-queue-hold-time"])),
    (r"zebra zapi-packets (\d+)", _number(["rib", "zapi-packets"])),
    (r"zebra dplane limit (\d+)", _number(["rib", "dataplane-queue-limit"])),
    (r"zebra route-map delay-timer (\d+)", _number(["rib", "route-map-delay"])),
    (
        r"allow-external-route-update",
        lambda doc, m: _put(doc, ["rib", "allow-external-route-update"], True),
    ),
    (
        r"(no )?zebra nexthop resolve-via-backup",
        _flag(["rib", "resolve-via-backup"]),
    ),
    (r"(no )?pbr nexthop-resolve", _flag(["rib", "pbr-nexthop-resolve"])),
    (
        r"zebra on-rib-process script (\S+)",
        lambda doc, m: _put(doc, ["rib", "on-rib-process-script"], m.group(1)),
    ),
    (
        r"ip(v6)? import-table (\d+)( mrib)?(?: distance (\d+))?(?: route-map (\S+))?",
        _import,
    ),
    (r"(no )?zebra nexthop kernel enable", _flag(["nexthop-group", "kernel-install"])),
    (r"(no )?zebra nexthop proto only", _flag(["nexthop-group", "protocol-only"])),
    (r"zebra nexthop-group keep (\d+)", _number(["nexthop-group", "keep-time"])),
    (
        r"zebra nexthop-group resilience buckets (\d+) idle-timer (\d+)"
        r" unbalanced-timer (\d+)",
        _resilience,
    ),
    (r"zebra kernel netlink batch-tx-buf (\d+) (\d+)", _batch),
    (
        r"zebra protodown reason-bit (\d+)",
        _number(["kernel", "protodown-reason-bit"]),
    ),
    (r"ip table range (\d+) (\d+)", _table_range),
    (r"mpls label global-block (\d+) (\d+)", _block("global-label-block")),
    (r"mpls label dynamic-block (\d+) (\d+)", _block("dynamic-label-block")),
    (r"mpls lsp (\d+) %s %s" % (ADDR, LABEL), _lsp),
    (r"mpls label bind (\S+/\d+) %s" % LABEL, _bind),
    (r"fpm address %s(?: port (\d+))?" % ADDR, _fpm_server),
    (r"(no )?fpm use-next-hop-groups", _flag(["fpm", "use-next-hop-groups"])),
    (r"(no )?fpm use-route-replace", _flag(["fpm", "use-route-replace"])),
]
RULES = [(re.compile(pattern + r"$"), rule) for pattern, rule in RULES]

REFUSED = [re.compile(r"(no )?ptm-enable$")]


def _vrf_filter(kind, family):
    "A rule for the route-map of a protocol of a filter of the family."
    if kind == "install":
        path = ["install-filter", "ipv%s" % family]
    else:
        path = ["next-hop-tracking", "ipv%s-filter" % family]

    def rule(doc, m):
        proto, rmap = m.group(1), m.group(2)
        if proto == "any":
            return _put(doc, path + ["all-protocols"], rmap)
        entry = _entry(doc, path + ["protocol"], ("name",), (proto,))
        if "route-map" in entry:
            return False
        entry["route-map"] = rmap
        return True

    return rule


# (pattern of a VRF's setting, rule): the rules change the document of the
# l3vpn's router, as RULES do
VRF_RULES = [
    (r"(?:ip )?router-id (\S+)", lambda doc, m: _put(doc, ["router-id"], m.group(1))),
    (r"ipv6 router-id (\S+)", lambda doc, m: _put(doc, ["ipv6-router-id"], m.group(1))),
    (r"ip protocol (\S+) route-map (\S+)", _vrf_filter("install", 4)),
    (r"ipv6 protocol (\S+) route-map (\S+)", _vrf_filter("install", 6)),
    (
        r"(no )?ip nht resolve-via-default",
        _flag(["next-hop-tracking", "ipv4-resolve-via-default"]),
    ),
    (
        r"(no )?ipv6 nht resolve-via-default",
        _flag(["next-hop-tracking", "ipv6-resolve-via-default"]),
    ),
    (r"ip nht (\S+) route-map (\S+)", _vrf_filter("nht", 4)),
    (r"ipv6 nht (\S+) route-map (\S+)", _vrf_filter("nht", 6)),
    (r"(no )?mpls fec nexthop-resolution", _flag(["mpls-fec-nexthop-resolution"])),
]
VRF_RULES = [(re.compile(pattern + r"$"), rule) for pattern, rule in VRF_RULES]
# a router ID at the top level that names its VRF
ROUTER_ID_OF_VRF = re.compile(r"((?:ipv6 |ip )?router-id \S+) vrf (\S+)$")
VRF_BLOCK = re.compile(r"vrf (\S+)$")
TABLE_RANGE_LINE = re.compile(r"ip table range (\d+) (\d+)$")

PSEUDOWIRE = re.compile(r"pseudowire (\S+)$")
PW_LINES = [
    (re.compile(r"neighbor %s$" % ADDR), lambda pw, m: pw.update(neighbor=m.group(1))),
    (
        re.compile(r"mpls label local (\d+) remote (\d+)$"),
        lambda pw, m: pw.update(
            {"local-label": int(m.group(1)), "remote-label": int(m.group(2))}
        ),
    ),
    (
        re.compile(r"control-word (include|exclude)$"),
        lambda pw, m: pw.update({"control-word": m.group(1) == "include"}),
    ),
]
BLOCK_END = {"exit", "!", "end"}

# Keywords written short in the configurations converted (see
# classic.SHORT_KEYWORDS): a line written so is its command.
SHORT_KEYWORDS = [
    (["ip"], "import", "import-table"),
    (["ipv6"], "import", "import-table"),
]


def _written_out(line):
    "line with the keywords of SHORT_KEYWORDS written out."
    words = line.split()
    full = classic.full_keywords(words, SHORT_KEYWORDS)
    return line if full == words else " ".join(full)


class Result:
    """A file read: the document, the documents of the routers of the
    VRFs' l3vpns {VRF: document}, the line numbers that leave, the
    refusals."""

    def __init__(self):
        self.doc = {}
        self.vrfs = {}
        self.taken = set()
        self.refusals = []


def _vrf_line(res, vrf, line, lineno):
    """A line of VRF vrf's settings: True if it is one (taken, or
    refused)."""
    m = TABLE_RANGE_LINE.match(line)
    if m:
        if vrf != "default":
            res.refusals.append((lineno, line, TABLE_RANGE))
        elif not _table_range(res.doc, m):
            res.refusals.append((lineno, line, TWICE))
        res.taken.add(lineno)
        return True
    for pattern, rule in VRF_RULES:
        m = pattern.match(line)
        if m:
            if len(vrf) > 15:
                res.refusals.append((lineno, line, VRF_NAME))
            elif not rule(res.vrfs.setdefault(vrf, {}), m):
                res.refusals.append((lineno, line, TWICE))
            res.taken.add(lineno)
            return True
    return False


def read(text):
    """The frr-router document of the classic text of a file (its part
    before a YANG section), the lines it takes and the refusals
    [(line number, line, reason)]."""
    res = Result()
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        line = raw.strip()
        lineno = i + 1
        i += 1
        if not line or line.startswith("!") or raw[0] in " \t" or line in BLOCK_END:
            continue
        line = _written_out(line)
        block = VRF_BLOCK.match(line)
        if block:
            # the block's lines are indented, its end is its first line that is not
            while i < len(lines) and (
                lines[i][:1] in (" ", "\t") or not lines[i].strip()
            ):
                i += 1
                _vrf_line(res, block.group(1), lines[i - 1].strip(), i)
            continue
        named = ROUTER_ID_OF_VRF.match(line)
        if named:
            _vrf_line(res, named.group(2), named.group(1), lineno)
            continue
        if _vrf_line(res, "default", line, lineno):
            continue
        pw = PSEUDOWIRE.match(line)
        if pw:
            entry = _entry(
                res.doc, ["mpls", "pseudowire"], ("interface",), (pw.group(1),)
            )
            res.taken.add(lineno)
            while i < len(lines) and (
                lines[i][:1] in (" ", "\t") or lines[i].strip() == "exit"
            ):
                sub = lines[i].strip()
                i += 1
                res.taken.add(i)
                if sub == "exit":
                    break
                for pattern, rule in PW_LINES:
                    m = pattern.match(sub)
                    if m:
                        rule(entry, m)
                        break
                else:
                    res.refusals.append((i, sub, NO_NODE))
            continue
        if any(p.match(line) for p in REFUSED):
            res.refusals.append((lineno, line, NO_NODE))
            continue
        for pattern, rule in RULES:
            m = pattern.match(line)
            if m:
                if not rule(res.doc, m):
                    res.refusals.append((lineno, line, TWICE))
                res.taken.add(lineno)
                break
    return res


def convert_text(text):
    """(the file converted, or None when it has no command to move, the
    refusals). A refused file is not converted."""
    head, body, lineno = conffile.split_text(text)
    res = read(head)
    if res.refusals:
        return None, res.refusals
    if not res.doc and not res.vrfs:
        return None, []
    section = classic.section_data(body, lineno) if body is not None else None
    if section and TOP in section and res.doc:
        return None, [(lineno, conffile.DIVIDER, IN_SECTION)]
    kept_text = _kept(head, res.taken)
    if res.vrfs:
        return _with_vrfs(text, head, body, lineno, kept_text, section or {}, res)
    if body is None:
        if kept_text and not kept_text.endswith("\n"):
            kept_text += "\n"
        note = NOTE[2:] if kept_text.endswith("!\n") else NOTE
        return (
            kept_text
            + note
            + conffile.DIVIDER
            + "\n"
            + model.dumps({TOP: res.doc})
            + "\n",
            [],
        )
    # the section's text stays byte for byte, the member goes last
    tail = "".join(text.splitlines(True)[len(head.splitlines(True)) :])
    divider_at = tail.index(conffile.DIVIDER)
    note_and_divider = tail[: divider_at + len(conffile.DIVIDER) + 1]
    sec = tail[divider_at + len(conffile.DIVIDER) + 1 :]
    if not sec.strip():
        return kept_text + note_and_divider + model.dumps({TOP: res.doc}) + "\n", []
    end = sec.rindex("}")
    before = sec[:end].rstrip()
    member = "%s\n  %s: %s\n" % (
        "," if before.rstrip()[-1] != "{" else "",
        json.dumps(TOP),
        _indented(res.doc),
    )
    return kept_text + note_and_divider + before + member + sec[end:], []


def _l3vpn_of(l3vpns, vrf):
    "The l3vpn of l3vpns whose VRF is vrf."
    for entry in l3vpns:
        if model.l3vpn_vrf(entry) == vrf:
            return entry
    return None


def _with_vrfs(text, head, body, lineno, kept_text, section, res):
    """The file with the routers of the VRFs' l3vpns: the section written
    again with them, and with frr-router's router where the file has
    router wide settings."""
    if res.doc:
        section[TOP] = res.doc
    l3vpns = section.setdefault(SERVICES, {}).setdefault("l3vpn", [])
    for vrf, doc in res.vrfs.items():
        entry = _l3vpn_of(l3vpns, vrf)
        if entry is None:
            entry = {"name": vrf}
            l3vpns.append(entry)
        elif TOP in entry:
            return None, [(lineno, conffile.DIVIDER, IN_SECTION)]
        entry[TOP] = doc
    if body is None:
        if kept_text and not kept_text.endswith("\n"):
            kept_text += "\n"
        note = VRF_NOTE[2:] if kept_text.endswith("!\n") else VRF_NOTE
        return (
            kept_text + note + conffile.DIVIDER + "\n" + model.dumps(section) + "\n",
            [],
        )
    # the note and the divider stay as they were
    tail = "".join(text.splitlines(True)[len(head.splitlines(True)) :])
    divider_at = tail.index(conffile.DIVIDER)
    note_and_divider = tail[: divider_at + len(conffile.DIVIDER) + 1]
    return kept_text + note_and_divider + model.dumps(section) + "\n", []


def _kept(head, taken):
    """head without the lines taken, the other lines byte for byte. A "!"
    line at the top level goes only when lines taken lay between it and
    the "!" line kept before it, and trailing empty lines go."""
    out = []
    removed = False
    for n, raw in enumerate(head.splitlines(), 1):
        if n in taken:
            removed = True
            continue
        if raw == "!" and removed and out and out[-1] == "!":
            removed = False
            continue
        if raw.strip():
            removed = False
        out.append(raw)
    while out and not out[-1].strip():
        out.pop()
    return "\n".join(out) + "\n" if out else ""


def _indented(doc):
    "doc as the value of a top-level member: two spaces in."
    return model.dumps(doc).replace("\n", "\n  ")
