# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Classic bfd configuration as frr-bfd's model data.

The classic block (the bfd node, its peers, profiles and S-BFD reflector
lines) leaves the text of a file and comes back as frr-bfd's tree in the
YANG section at the end of the file:

- A profile becomes an entry of /frr-bfd:bfd/profile, a reflector line one
  entry of /frr-bfd:bfd/sbfd-reflector per discriminator or range.
- A peer goes into the l3vpn of its VRF: the l3vpn named default without
  vrf, else the l3vpn whose VRF the peer names. A missing l3vpn is made
  with its name alone.
- A single hop peer becomes an entry of single-hop, keyed by address and
  interface. A peer without interface takes the interface of the same file
  whose addresses cover the peer, one interface or the file is refused.
- A multi hop peer becomes an entry of multi-hop, keyed by address and
  local address.
- An S-BFD peer becomes an entry of sbfd, keyed by its name: an initiator
  with its reflector's address and discriminator, an echo session with
  its SRv6 segments.
- A setting equal to the default of the classic configuration is unset,
  the meaning classic configuration gave it: the session takes its
  profile's value. A "no" line unsets.

A line the schema has no place for is listed, not silently dropped. A peer
the schema refuses (an IPv4 S-BFD initiator without SRv6, an unspecified
or IPv4-mapped address) is listed with its lines. A file whose peer has no
interface to take is refused whole and left as it is.
"""

import ipaddress
import json
import os
import re
import subprocess
import tempfile

import classic
import conffile
import model

DIVIDER = classic.DIVIDER
DEFAULT_L3VPN = model.DEFAULT_L3VPN
TOP = "frr-bfd:bfd"
SERVICES = "frr-services:services"
NOTE = "!\n! BFD is the tree below.\n!\n"
# the longest VRF name the kernel takes: a longer l3vpn name needs vrf
IFNAMSIZ = 15

# A setting equal to these is unset (bfdd's classic defaults).
DEFAULTS = {
    "detect-multiplier": 3,
    "transmit-interval": 300,
    "receive-interval": 300,
    "echo/transmit-interval": 50,
    "echo/receive-interval": 50,
    "minimum-ttl": 254,
}

# The settings each kind of entry has (frr-bfd.yang's groupings).
STATE = {"admin-state", "log-session-changes"}
TIMERS = {"detect-multiplier", "transmit-interval", "receive-interval"}
MODES = {"passive", "demand-mode"}
AUTH = {"authentication/key-chain", "authentication/meticulous"}
ECHO = {"echo/enabled", "echo/transmit-interval", "echo/receive-interval"}
MHOP = {"minimum-ttl"}
SETTINGS = {
    "profile": STATE | TIMERS | MODES | AUTH | ECHO | MHOP,
    "single-hop": STATE | TIMERS | MODES | AUTH | ECHO | {"profile"},
    "multi-hop": STATE | TIMERS | MODES | AUTH | MHOP | {"profile"},
    "sbfd": STATE | TIMERS | MHOP | {"profile"},
}

NO_PLACE = "%s has no place in frr-bfd's %s"
AUTH_SBFD = "authentication does not apply to S-BFD sessions"
SINGLE_HOP_TTL = "minimum-ttl applies to multi hop sessions"
UNKNOWN = "not a classic bfd line"
UNDEFINED_PROFILE = "names profile %s, which no line of the file defines"
NO_INTERFACE = "single hop peer %s: no interface of the file covers it"
INTERFACES = "single hop peer %s: interfaces %s of the file cover it"
REFLECTOR_SOURCE = "the source address %s of the reflector has no place"
ECHO_PEER = "peer %s: an S-BFD echo session is sent to its local address %s"
UNSPECIFIED = "peer %s: the unspecified address names no system"
MAPPED = "peer %s: an IPv4-mapped IPv6 address is refused"
IPV4_INITIATOR = "peer %s: an IPv4 S-BFD initiator needs SRv6"
MULTIHOP_INTERFACE = "peer %s: a multi hop session has no interface"
MULTIHOP_LOCAL = "peer %s: a multi hop session needs local-address"
FAMILIES = "peer %s: local-address %s is of another family"
SECTION_NOT_TREE = "the YANG section is not written as the tool writes it"
SECTION_HAS_BFD = "the YANG section holds frr-bfd already"
NOT_A_PROFILE_NAME = "profile name %s is refused by frr-bfd"
PROFILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


class Entry:
    "A peer or profile being read: its tree and the lines it took."

    def __init__(self, kind, key, vrf, lineno, line):
        self.kind = kind
        self.key = key
        self.vrf = vrf
        self.tree = {}
        self.lines = [(lineno, line)]
        self.refusal = None
        self.profile_line = None


def _put(tree, path, value):
    *head, leaf = path.split("/")
    for name in head:
        tree = tree.setdefault(name, {})
    tree[leaf] = value


def _drop(tree, path):
    *head, leaf = path.split("/")
    for name in head:
        tree = tree.get(name, {})
    tree.pop(leaf, None)


def _number(path, value):
    "The value of a numeric setting, None where it is the classic default."
    return None if DEFAULTS.get(path) == value else value


def setting(words):
    """A line of a peer or profile node: [(path, value)], value None for
    unset, or None for a line that is no setting."""
    no = words[0] == "no"
    w = words[1:] if no else words
    if w == ["shutdown"]:
        return [("admin-state", None if no else "disable")]
    flags = {
        "passive-mode": "passive",
        "log-session-changes": "log-session-changes",
        "demand-mode": "demand-mode",
        "echo-mode": "echo/enabled",
    }
    if len(w) == 1 and w[0] in flags:
        return [(flags[w[0]], None if no else True)]
    numbers = {
        "detect-multiplier": "detect-multiplier",
        "transmit-interval": "transmit-interval",
        "receive-interval": "receive-interval",
        "minimum-ttl": "minimum-ttl",
    }
    if w and w[0] in numbers and len(w) <= 2:
        path = numbers[w[0]]
        if no or len(w) == 1:
            return [(path, None)]
        return [(path, _number(path, int(w[1])))]
    if w and w[0] == "echo-interval" and len(w) <= 2:
        if no or len(w) == 1:
            return [("echo/transmit-interval", None), ("echo/receive-interval", None)]
        value = int(w[1])
        return [
            ("echo/transmit-interval", _number("echo/transmit-interval", value)),
            ("echo/receive-interval", _number("echo/receive-interval", value)),
        ]
    if w[:1] == ["echo"] and len(w) in (2, 3):
        path = {
            "transmit-interval": "echo/transmit-interval",
            "receive-interval": "echo/receive-interval",
        }.get(w[1])
        if path is None:
            return None
        if no or len(w) == 2:
            return [(path, None)]
        value = 0 if w[2] == "disabled" else int(w[2])
        return [(path, _number(path, value))]
    if w[:2] == ["authentication", "key-chain"] and len(w) == 3:
        if no:
            return [("authentication/key-chain", None)]
        return [("authentication/key-chain", w[2])]
    if w == ["authentication", "algorithm", "meticulous"]:
        return [("authentication/meticulous", None if no else True)]
    if w[:1] == ["profile"] and len(w) == 2:
        return [("profile", None if no else w[1])]
    return None


def _address(word):
    try:
        return ipaddress.ip_address(word)
    except ValueError:
        return None


def _address_refusal(peer, *words):
    for word in words:
        addr = _address(word)
        if addr is None:
            continue
        if addr.is_unspecified:
            return UNSPECIFIED % peer
        if addr.version == 6 and addr.ipv4_mapped is not None:
            return MAPPED % peer
    return None


def peer_line(words):
    """A peer line's entry, None for a line that is no peer: (kind, key,
    vrf, tree, refusal of the entry or None)."""
    if words[:1] != ["peer"] or len(words) < 2:
        return None
    peer = words[1]
    if _address(peer) is None:
        return None
    rest = words[2:]
    if rest[:1] == ["bfd-mode"]:
        return _sbfd_line(peer, rest)
    opts = {}
    i = 0
    while i < len(rest):
        word = rest[i]
        if word == "multihop":
            opts["multihop"] = True
            i += 1
        elif word in ("local-address", "interface", "vrf") and i + 1 < len(rest):
            opts[word] = rest[i + 1]
            i += 2
        else:
            return None
    vrf = opts.get("vrf", DEFAULT_L3VPN)
    local = opts.get("local-address")
    refusal = _address_refusal(peer, peer, local)
    if local and _address(local).version != _address(peer).version:
        refusal = refusal or FAMILIES % (peer, local)
    if opts.get("multihop"):
        if "interface" in opts:
            refusal = refusal or MULTIHOP_INTERFACE % peer
        if not local:
            refusal = refusal or MULTIHOP_LOCAL % peer
        tree = {"address": peer, "source-address": local}
        return "multi-hop", (peer, local), vrf, tree, refusal
    tree = {"address": peer, "interface": opts.get("interface")}
    if local:
        tree["source-address"] = local
    return "single-hop", (peer, opts.get("interface")), vrf, tree, refusal


def _sbfd_line(peer, rest):
    "An S-BFD peer line: the words after the peer's address."
    if len(rest) < 4 or rest[2] != "bfd-name":
        return None
    mode, name = rest[1], rest[3]
    w = rest[4:]
    tree = {"name": name}
    if w[:1] == ["multihop"]:
        tree["multi-hop"] = True
        w = w[1:]
    if w[:1] != ["local-address"] or len(w) < 2:
        return None
    local = w[1]
    tree["source-address"] = local
    w = w[2:]
    vrf = DEFAULT_L3VPN
    if w[:1] == ["vrf"] and len(w) >= 2:
        vrf = w[1]
        w = w[2:]
    refusal = _address_refusal(peer, peer, local)
    if mode == "sbfd-init":
        if w[:1] != ["remote-discr"] or len(w) < 2:
            return None
        tree["initiator"] = {"address": peer, "remote-discriminator": int(w[1])}
        w = w[2:]
    elif mode == "sbfd-echo":
        tree["echo"] = {}
    else:
        return None
    if w:
        if w[:1] != ["srv6-source-ipv6"] or len(w) < 4 or w[2] != "srv6-encap-data":
            return None
        tree["srv6"] = {"source-address": w[1], "segment": w[3:]}
        refusal = refusal or _address_refusal(peer, *w[1:2] + w[3:])
    if mode == "sbfd-init" and _address(peer).version != _address(local).version:
        refusal = refusal or FAMILIES % (peer, local)
    if mode == "sbfd-init" and _address(peer).version == 4 and "srv6" not in tree:
        refusal = refusal or IPV4_INITIATOR % peer
    return "sbfd", name, vrf, tree, refusal


def reflector_line(words):
    """An sbfd reflector line: (source address, [(first, last)]), None for
    a line that is none."""
    if words[:3] != ["sbfd", "reflector", "source-address"]:
        return None
    if len(words) < 6 or words[4] != "discriminator":
        return None
    ranges = []
    for word in words[5:]:
        first, _, last = word.partition("-")
        ranges.append((int(first), int(last or first)))
    return words[3], ranges


class Interfaces:
    "The interfaces of a file's text with their VRF and addresses."

    def __init__(self, lines):
        self.addrs = []
        current = None
        for raw in lines:
            words = raw.split()
            if not words or words[0].startswith("!"):
                continue
            if not raw[0].isspace():
                current = None
                if words[0] == "interface" and len(words) >= 2:
                    vrf = words[3] if words[2:3] == ["vrf"] else None
                    current = (words[1], vrf)
                continue
            if current and words[0] in ("ip", "ipv6") and words[1:2] == ["address"]:
                try:
                    iface = ipaddress.ip_interface(words[2])
                except (ValueError, IndexError):
                    continue
                self.addrs.append((current[0], current[1], iface))

    def covering(self, peer, vrf):
        """The interfaces whose subnets hold peer: those that name the
        peer's VRF, else those that name none (bound by the kernel)."""
        addr = ipaddress.ip_address(peer)
        named, unnamed = [], []
        for name, ivrf, iface in self.addrs:
            if iface.network.prefixlen == iface.network.max_prefixlen:
                continue
            if addr not in iface.network or addr == iface.ip:
                continue
            if ivrf in (None, DEFAULT_L3VPN) and vrf == DEFAULT_L3VPN:
                found = named
            elif ivrf == vrf:
                found = named
            elif ivrf is None:
                found = unnamed
            else:
                continue
            if name not in found:
                found.append(name)
        return named or unnamed


class Result:
    """A file's classic bfd configuration read: the lines of its blocks,
    the tree of each entry, what has no place and what refuses the file."""

    def __init__(self):
        self.block = set()
        self.profiles = {}
        self.reflectors = []
        self.entries = {}
        self.unplaced = []
        self.refusals = []
        self.notes = []
        self.moved = 0

    def unplace(self, lineno, line, reason):
        self.unplaced.append((lineno, line, reason))

    @property
    def ok(self):
        return not self.refusals

    @property
    def converts(self):
        return bool(self.block)


class Reader:
    "The classic parser's nodes over a file's lines."

    def __init__(self, lines):
        self.lines = lines
        self.res = Result()
        self.interfaces = Interfaces(lines)
        self.cur = None

    def read(self):
        i = 0
        n = len(self.lines)
        while i < n:
            raw = self.lines[i]
            if raw.strip() == "bfd" and not raw[0].isspace():
                i = self._block(i)
                continue
            i += 1
        self._finish()
        return self.res

    def _block(self, start):
        """The bfd block that starts at line index start: index after it.
        It ends at the first line at the start of a line that is no
        comment, an exit there belongs to it. Comment lines at the start
        of a line in front of that line stay in the text."""
        res = self.res
        res.block.add(start + 1)
        i = start + 1
        last = start
        while i < len(self.lines):
            raw = self.lines[i]
            text = raw.strip()
            if raw and not raw[0].isspace() and text and not text.startswith("!"):
                if text == "exit":
                    last = i
                break
            # an indented line is the block's, comments too
            if text and (raw[0].isspace() or not text.startswith("!")):
                for j in range(last + 1, i + 1):
                    res.block.add(j + 1)
                last = i
                if not text.startswith("!"):
                    self._line(i + 1, text)
            i += 1
        for j in range(start, last + 1):
            res.block.add(j + 1)
        self._close()
        return last + 1

    def _close(self):
        if self.cur is not None:
            self._store(self.cur)
        self.cur = None

    def _line(self, lineno, text):
        words = text.split()
        if words == ["exit"]:
            if self.cur is not None:
                self._close()
            return
        # a profile line in a profile node is the bfd node's next profile
        if self.cur is not None and not (
            self.cur.kind == "profile" and words[:1] == ["profile"]
        ):
            change = setting(words)
            if change is not None:
                self._setting(lineno, text, change)
                return
        self._bfd_node(lineno, text, words)

    def _bfd_node(self, lineno, text, words):
        res = self.res
        self._close()
        peer = peer_line(words)
        if peer is not None:
            kind, key, vrf, tree, refusal = peer
            self.cur = Entry(kind, key, vrf, lineno, text)
            self.cur.tree = tree
            self.cur.refusal = refusal
            res.moved += 1
            return
        if words[:1] == ["profile"] and len(words) == 2:
            self.cur = Entry("profile", words[1], None, lineno, text)
            res.moved += 1
            if not PROFILE_NAME.match(words[1]):
                self.cur.refusal = NOT_A_PROFILE_NAME % words[1]
            return
        refl = reflector_line(words)
        if refl is not None:
            source, ranges = refl
            for first, last in ranges:
                res.reflectors.append(
                    {"first-discriminator": first, "last-discriminator": last}
                )
            res.moved += 1
            res.notes.append((lineno, text, REFLECTOR_SOURCE % source))
            return
        if words[:1] == ["no"]:
            self._removal(lineno, text, words[1:])
            return
        res.unplace(lineno, text, UNKNOWN)

    def _removal(self, lineno, text, words):
        res = self.res
        res.moved += 1
        peer = peer_line(words)
        if peer is not None:
            kind, key, vrf = peer[:3]
            res.entries.get(vrf, {}).get(kind, {}).pop(key, None)
            return
        if words[:1] == ["profile"] and len(words) == 2:
            res.profiles.pop(words[1], None)
            return
        if words[:2] == ["sbfd", "reflector"]:
            res.reflectors = []
            if len(words) > 2 and words[2] != "all":
                res.unplace(lineno, text, UNKNOWN)
            return
        res.unplace(lineno, text, UNKNOWN)

    def _setting(self, lineno, text, change):
        cur = self.cur
        cur.lines.append((lineno, text))
        self.res.moved += 1
        allowed = SETTINGS[cur.kind]
        for path, value in change:
            if path not in allowed:
                if path.startswith("authentication") and cur.kind == "sbfd":
                    reason = AUTH_SBFD
                elif path == "minimum-ttl" and cur.kind == "single-hop":
                    reason = SINGLE_HOP_TTL
                else:
                    reason = NO_PLACE % (path, cur.kind)
                if value is not None:
                    self.res.unplace(lineno, text, reason)
                continue
            if path == "profile":
                cur.profile_line = (lineno, text) if value is not None else None
            if value is None:
                _drop(cur.tree, path)
                if path == "authentication/key-chain":
                    _drop(cur.tree, "authentication/meticulous")
            else:
                _put(cur.tree, path, value)
        for container in ("echo", "authentication"):
            if cur.tree.get(container) == {} and not (
                cur.kind == "sbfd" and container == "echo"
            ):
                del cur.tree[container]

    def _store(self, cur):
        res = self.res
        if cur.refusal is not None:
            for lineno, text in cur.lines:
                res.unplace(lineno, text, cur.refusal)
            return
        if cur.kind == "profile":
            tree = {"name": cur.key}
            tree.update(cur.tree)
            old = res.profiles.get(cur.key)
            if old is not None:
                old.tree.update(cur.tree)
                old.lines += cur.lines
                return
            cur.tree = tree
            res.profiles[cur.key] = cur
            return
        if cur.kind == "sbfd" and cur.tree.get("echo") is not None:
            peer = cur.lines[0][1].split()[1]
            if peer != cur.tree["source-address"]:
                res.notes.append(
                    cur.lines[0] + (ECHO_PEER % (peer, cur.tree["source-address"]),)
                )
        lists = res.entries.setdefault(cur.vrf, {}).setdefault(cur.kind, {})
        old = lists.get(cur.key)
        if old is not None:
            old.tree.update({k: v for k, v in cur.tree.items()})
            old.lines += cur.lines
            old.profile_line = cur.profile_line or old.profile_line
            return
        lists[cur.key] = cur

    def _finish(self):
        "Interfaces of single hop peers, profiles that are named and defined."
        res = self.res
        for vrf, lists in res.entries.items():
            for kind, entries in lists.items():
                for entry in list(entries.values()):
                    if kind == "single-hop" and entry.tree["interface"] is None:
                        self._interface(vrf, entry)
                    name = entry.tree.get("profile")
                    if name is not None and name not in res.profiles:
                        del entry.tree["profile"]
                        lineno, text = entry.profile_line
                        res.unplace(lineno, text, UNDEFINED_PROFILE % name)

    def _interface(self, vrf, entry):
        res = self.res
        peer = entry.tree["address"]
        names = self.interfaces.covering(peer, vrf)
        lineno, text = entry.lines[0]
        if len(names) != 1:
            reason = (
                INTERFACES % (peer, ", ".join(names)) if names else NO_INTERFACE % peer
            )
            res.refusals.append((lineno, text, reason))
            return
        entry.tree["interface"] = names[0]
        res.notes.append((lineno, text, "interface %s covers the peer" % names[0]))


def read(text):
    "The classic bfd configuration of a file's text (before its section)."
    return Reader(classic.text_lines(text)).read()


def _entry_tree(entry):
    "An entry's tree with its key first, the settings after."
    tree = dict(entry.tree)
    first = {}
    for key in ("name", "address", "interface", "source-address"):
        if key in tree:
            first[key] = tree.pop(key)
    first.update(tree)
    return first


def trees(res):
    """(the tree of /frr-bfd:bfd, {vrf: the tree of the l3vpn's frr-bfd:bfd})."""
    top = {}
    if res.profiles:
        top["profile"] = [p.tree for p in res.profiles.values()]
    if res.reflectors:
        top["sbfd-reflector"] = res.reflectors
    per_vrf = {}
    for vrf, lists in res.entries.items():
        tree = {}
        for kind in ("single-hop", "multi-hop", "sbfd"):
            entries = lists.get(kind)
            if entries:
                tree[kind] = [_entry_tree(e) for e in entries.values()]
        if tree:
            per_vrf[vrf] = tree
    return top, per_vrf


def _l3vpn_vrf(entry):
    return entry.get("vrf", entry["name"])


def merge(doc, top, per_vrf):
    "doc with frr-bfd's trees: the l3vpn of each VRF made where it is missing."
    if top:
        doc[TOP] = top
    if not per_vrf:
        return doc
    l3vpns = doc.setdefault(SERVICES, {}).setdefault("l3vpn", [])
    for vrf, tree in per_vrf.items():
        for entry in l3vpns:
            if _l3vpn_vrf(entry) == vrf:
                break
        else:
            entry = {"name": vrf}
            if len(vrf) > IFNAMSIZ:
                entry["vrf"] = vrf
            if vrf == DEFAULT_L3VPN:
                l3vpns.insert(0, entry)
            else:
                l3vpns.append(entry)
        entry["frr-bfd:bfd"] = tree
    return doc


def _has_bfd(doc):
    if TOP in doc:
        return True
    for entry in doc.get(SERVICES, {}).get("l3vpn", []):
        if "frr-bfd:bfd" in entry:
            return True
    return False


def convert_text(text):
    """A file converted: (the new text or None, Result). None where the
    file has no bfd block or is refused."""
    res = read(text)
    if not res.converts or not res.ok:
        return None, res
    lines = text.splitlines(True)
    head, body, divider = conffile.split_text(text)
    keep = []
    for i, line in enumerate(lines, 1):
        if divider is not None and i >= divider:
            break
        if i in res.block:
            continue
        # a "!" on both sides of a removed block: one is left
        if (
            i - 1 in res.block
            and line.strip() == "!"
            and keep
            and keep[-1].strip() == "!"
        ):
            continue
        keep.append(line)
    top, per_vrf = trees(res)
    if body is None:
        doc = merge({}, top, per_vrf)
        kept = "".join(keep)
        if not doc:
            return kept, res
        return _with_section(kept, doc), res
    section = classic.section_data(body, divider)
    if body.strip() and model.dumps(section) != body.strip():
        res.refusals.append((divider, DIVIDER, SECTION_NOT_TREE))
        return None, res
    if _has_bfd(section):
        res.refusals.append((divider, DIVIDER, SECTION_HAS_BFD))
        return None, res
    doc = merge(section, top, per_vrf)
    prefix = "".join(keep)
    # the note and the divider stay as they are
    return prefix + "".join(lines[divider - 1 : divider]) + model.dumps(doc) + "\n", res


def _with_section(text, doc):
    body = text
    if body and not body.endswith("\n"):
        body += "\n"
    note = NOTE[2:] if body.endswith("!\n") else NOTE
    return body + note + DIVIDER + "\n" + model.dumps(doc) + "\n"


def bfd_files(suite_dir):
    "The files of a suite with a classic bfd block."
    for root, dirs, files in os.walk(suite_dir):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in sorted(files):
            if not (name.endswith(".conf") or ".conf." in name):
                continue
            path = os.path.join(root, name)
            with open(path, errors="replace") as f:
                if any(
                    line.rstrip("\n").rstrip() == "bfd" and not line[0].isspace()
                    for line in f
                ):
                    yield path


def key_chains(text):
    "The key chains a file's classic text defines."
    return [
        line.split()[2]
        for line in classic.text_lines(text)
        if line.startswith("key chain ") and len(line.split()) == 3
    ]


def keychain_data(names):
    "ietf-key-chain data for yanglint, the key chains by name."
    if not names:
        return {}
    return {"ietf-key-chain:key-chains": {"key-chain": [{"name": n} for n in names]}}


def section_json(text):
    "The YANG section of a converted file as JSON text, None without one."
    head, body, divider = conffile.split_text(text)
    return body


def describe(rel, res):
    "Report lines of one file."
    out = []
    for lineno, line, reason in res.refusals:
        out.append("  REFUSED %s:%d: %s: %s" % (rel, lineno, line, reason))
    for lineno, line, reason in res.unplaced:
        out.append("  no place %s:%d: %s: %s" % (rel, lineno, line, reason))
    for lineno, line, reason in res.notes:
        out.append("  note %s:%d: %s: %s" % (rel, lineno, line, reason))
    return out


def cmd(args):
    "convert.py bfd: convert the classic bfd blocks of suites."
    yang_dirs = args.validate.split(":") if args.validate else None
    names = args.suite or sorted(
        n
        for n in os.listdir(args.topotests)
        if os.path.isdir(os.path.join(args.topotests, n)) and n != "lib"
    )
    report = []
    totals = {"suites": 0, "files": 0, "refused": 0, "lines": 0, "no place": 0}
    for name in names:
        suite_dir = os.path.join(args.topotests, name)
        files = list(bfd_files(suite_dir))
        if not files:
            continue
        totals["suites"] += 1
        lines = ["%s:" % name]
        for path in files:
            rel = os.path.relpath(path, suite_dir)
            with open(path) as f:
                text = f.read()
            new, res = convert_text(text)
            if new is not None and yang_dirs and DIVIDER in new:
                err = validate(new, text, yang_dirs)
                if err:
                    res.refusals.append((0, "", "yanglint: " + err.splitlines()[0]))
                    new = None
            totals["files"] += 1
            totals["lines"] += res.moved
            totals["no place"] += len(res.unplaced)
            if new is None:
                totals["refused"] += 1
            lines += describe(rel, res)
            if new is not None and args.write:
                with open(path, "w") as f:
                    f.write(new)
        report += lines
    summary = (
        "%(suites)d suites, %(files)d files, %(refused)d refused, "
        "%(lines)d lines moved, %(no place)d lines without a place" % totals
    )
    if args.report:
        with open(args.report, "w") as f:
            f.write("\n".join(report + [summary]) + "\n")
    print(summary)
    return 0


def validate(new, old, yang_dirs):
    """yanglint's complaint about the converted section, None when it
    validates. The key chains of the file's classic text are joined:
    mgmtd holds them from that text."""
    doc = json.loads(section_json(new))
    doc.update(keychain_data(key_chains(old)))
    paths = []
    for d in yang_dirs:
        paths += ["-p", d]
    with tempfile.NamedTemporaryFile("w", suffix=".json") as tmp:
        json.dump(doc, tmp)
        tmp.flush()
        proc = subprocess.run(
            ["yanglint"]
            + paths
            + ["-t", "config"]
            + model.module_files(doc, yang_dirs)
            + [tmp.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    if proc.returncode:
        return proc.stdout.strip().replace(tmp.name, "<section>")
    return None
