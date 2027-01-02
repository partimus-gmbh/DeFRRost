# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The lines of an Ethernet segment at its interface to entries of the list
ethernet-segment of frr-services (yang/frr-services.yang):

    interface bond1                       {
     evpn mh es-id 1                        "name": "bond1",
     evpn mh es-sys-mac 44:38:39:ff:ff:01   "esi": "03:44:38:39:ff:ff:01:00:00:01",
     evpn mh es-df-pref 50000               "interface": "bond1",
                                            "df-election": {"preference": 50000}
                                          }

The ESI is the one zebra made of the lines, so nothing changes on the wire
and the nodes of a segment can be converted one after the other.

The three lines leave the interface blocks, every other line stays. Each
line that does not come back in an entry has a note that says why. A line
is refused that zebra refused too, and entries of the section that
contradict the lines: no release had both. A segment zebra had and no
entry can hold refuses the file as well: without it the node would come
back with one segment less. Only who asks for it gets the rest of the file
converted, with a note on each line of such a segment.
"""

import re

import classic

TOP = "frr-services:services"
LIST = "ethernet-segment"

# frr-vrf:linux-ifname and frr-vrf:name-type
IFNAME = re.compile(r"(?!\.\.?$)[!-.0-9;-~]{1,15}")
ENTRY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
ESI = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){9}")
MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
ZERO = ":".join(["00"] * 10)
ONES = ":".join(["ff"] * 10)

OUTSIDE = "a segment outside of an interface"
NO_VALUE = "a value the command did not take"
TWO_PORTS = "%s has the ESI %s too (line %d)"
IN_SECTION = "the entry %s of the YANG section has the same %s with another %s"
NOT_A_LIST = "the YANG section has no list where the Ethernet segments go"

REPLACED = "dropped, line %d replaces it"
TAKEN_AWAY = "dropped, it takes a setting away"
NO_SEGMENT = "dropped, it made no segment: %s"
HAD_SEGMENT = "dropped, the interface had a segment: %s"
SAME = "dropped, the entry %s of the YANG section is this segment"

WHY_HALF = "a segment needs both es-id and es-sys-mac"
WHY_ZERO = "an ESI or a system MAC of zeros is none"
WHY_NO_ID = "it has no es-id"
WHY_IFNAME = "no device can have the interface's name"
WHY_ASCII = "an entry names a device in ASCII only, rename the bond"
WHY_ONES = "this ESI is reserved, take another one on all nodes of the segment"
INVALID = (
    "no entry can hold the segment of interface %s: %s, or convert the file"
    " without the segment with --skip-invalid-segments"
)


class _Port:
    "What the lines at one interface say: {setting: (value, line number)}."

    def __init__(self, name):
        self.name = name
        self.set = {}

    def esi(self):
        """(the ESI the lines make or None, why they make none)."""
        if "esi" in self.set:
            esi = self.set["esi"][0]
            return (None, WHY_ZERO) if esi == ZERO else (esi, None)
        if "mac" in self.set and "id" in self.set:
            mac, lid = self.set["mac"][0], self.set["id"][0]
            if mac == ZERO[: len(mac)]:
                return None, WHY_ZERO
            return (
                "03:%s:%s" % (mac, "%02x:%02x:%02x" % tuple(lid.to_bytes(3, "big"))),
                None,
            )
        if "mac" in self.set or "id" in self.set:
            return None, WHY_HALF
        return None, WHY_NO_ID

    def lines(self):
        return sorted(lineno for _, lineno in self.set.values())


class Lines:
    """The lines of segments in the classic text of a file. taken: their
    line numbers. notes: [(line number, note)]. refusals: [(line number,
    line, reason)]. skipped: the number of segments left out."""

    def __init__(self):
        self.ports = {}
        self.taken = {}
        self.notes = []
        self.refusals = []
        self.skipped = 0

    def _drop(self, port, setting, by):
        "The line of setting, if there is one, has no effect any more."
        if setting in port.set:
            self.notes.append((port.set.pop(setting)[1], REPLACED % by))

    def _line(self, port, lineno, words):
        "One line of port: words are those after evpn mh, no in front."
        no = words[0] == "no"
        name, values = words[int(no)], words[int(no) + 1 :]
        if no:
            # the old commands took any value behind a no
            gone = {"es-id": ("esi", "id"), "es-sys-mac": ("mac",)}
            for setting in gone.get(name, ("pref",)):
                self._drop(port, setting, lineno)
            self.notes.append((lineno, TAKEN_AWAY))
            return True
        if len(values) != 1:
            return False
        value = values[0].lower()
        number = int(value) if re.fullmatch(r"[0-9]+", value) else 0
        if name == "es-df-pref" and 1 <= number <= 65535:
            setting, value, ends = "pref", number, ()
        elif name == "es-sys-mac" and MAC.fullmatch(value):
            setting, ends = "mac", ("esi",)
        elif name == "es-id" and 1 <= number <= 16777215:
            setting, value, ends = "id", number, ("esi",)
        elif name == "es-id" and ESI.fullmatch(value):
            setting, ends = "esi", ("mac", "id")
        else:
            return False
        # a whole ESI and the pair of MAC and number end each other
        for old in (setting,) + ends:
            self._drop(port, old, lineno)
        port.set[setting] = (value, lineno)
        return True


def _segment_words(words):
    "The words of a line of a segment behind evpn mh, with its no, or None."
    no = words[:1] == ["no"]
    rest = words[int(no) :]
    if rest[:2] != ["evpn", "mh"] or rest[2:3] not in (
        ["es-id"],
        ["es-sys-mac"],
        ["es-df-pref"],
    ):
        return None
    return ["no"] * no + rest[2:]


def read(text):
    "The lines of segments in the classic text of a file."
    res = Lines()
    port = None
    for lineno, raw in enumerate(classic.text_lines(text), 1):
        words = raw.split()
        if words[:1] in (["interface"], ["int"]) and len(words) > 1:
            # a name is one interface, whatever VRF the block names
            port = words[1]
            continue
        if words and words[0] in classic.BLOCK_WORDS:
            port = None
            continue
        segment = _segment_words(words)
        if segment is None:
            continue
        res.taken[lineno] = raw
        if port is None:
            res.refusals.append((lineno, raw.strip(), OUTSIDE))
        elif not res._line(res.ports.setdefault(port, _Port(port)), lineno, segment):
            res.refusals.append((lineno, raw.strip(), NO_VALUE))
    return res


def _get(node, name):
    "A member of a node, with or without its module."
    return node.get(name, node.get("frr-services:" + name))


def _entry_name(ifname, taken):
    "A free name for the entry of ifname, its own if that is one."
    base = ifname
    if not ENTRY.fullmatch(base):
        base = re.sub(r"[^A-Za-z0-9._-]", "-", base)
        if not re.match(r"[A-Za-z0-9]", base):
            base = "es" + base
    name, n = base, 1
    while name in taken:
        n += 1
        name = "%s-%d" % (base, n)
    return name


def _is_device(name):
    "Whether a device can have the name, in whatever characters."
    if IFNAME.fullmatch(name):
        return True
    ascii_only = all("!" <= c <= "~" for c in name)
    size = len(name.encode("utf-8", "surrogateescape"))
    return not (ascii_only or size > 15 or re.search(r"[/:]", name))


def _why_invalid(port, esi):
    """(why no entry can hold the segment of a port, the line to change),
    or None."""
    if not IFNAME.fullmatch(port.name):
        return WHY_ASCII, port.lines()[0]
    if esi == ONES:
        return WHY_ONES, port.set["esi"][1]
    return None


def join(res, section, skip_invalid=False):
    """The entries of the lines read, joined to those of the section's
    document: the list or None when the lines make no new entry. Adds to
    the notes and the refusals of res. With skip_invalid, a segment that no
    entry can hold is left out and counted, without it it is refused. Its ESI
    at another interface is refused either way."""
    services = section.get(TOP, {})
    held = _get(services, LIST) if isinstance(services, dict) else None
    if held is None and isinstance(services, dict):
        held = []
    if not isinstance(held, list) or not all(isinstance(e, dict) for e in held):
        res.refusals.append(
            (min(res.taken), res.taken[min(res.taken)].strip(), NOT_A_LIST)
        )
        return None

    new, by_esi = [], {}
    for port in res.ports.values():
        esi, why = port.esi()
        if esi is not None and not _is_device(port.name):
            esi, why = None, WHY_IFNAME
        if esi is None:
            res.notes += [(n, NO_SEGMENT % why) for n in port.lines()]
            continue
        invalid = _why_invalid(port, esi)
        if invalid and skip_invalid:
            res.notes += [(n, HAD_SEGMENT % invalid[0]) for n in port.lines()]
            res.skipped += 1
        elif invalid:
            why, n = invalid
            res.refusals.append((n, res.taken[n].strip(), INVALID % (port.name, why)))
        # nobody has the reserved ESI. Any other one is taken, also by a segment
        # that is left out: the other nodes have it for the bond it was at
        if esi == ONES:
            continue
        if esi in by_esi:
            other = by_esi[esi]
            for one, two in ((other, port), (port, other)):
                n = one.lines()[0]
                reason = TWO_PORTS % ("interface " + two.name, esi, two.lines()[0])
                res.refusals.append((n, res.taken[n].strip(), reason))
            continue
        by_esi[esi] = port
        same = False
        for entry in held:
            entry_esi = str(_get(entry, "esi")).lower() == esi
            entry_port = _get(entry, "interface") == port.name
            if entry_esi and entry_port:
                same = True
                res.notes += [(n, SAME % _get(entry, "name")) for n in port.lines()]
            elif entry_esi or entry_port:
                words = ("ESI", "interface") if entry_esi else ("interface", "ESI")
                n = port.lines()[0]
                reason = IN_SECTION % ((_get(entry, "name"),) + words)
                res.refusals.append((n, res.taken[n].strip(), reason))
        if not same and not invalid:
            new.append((port, esi))
    if res.refusals or not new:
        return None

    names = {str(_get(entry, "name")) for entry in held}
    named = {}
    # the names that are free as they are first, so that no made one takes them
    free = [p.name for p, _ in new if ENTRY.fullmatch(p.name) and p.name not in names]
    names.update(free)
    for port, _ in new:
        named[port.name] = (
            port.name if port.name in free else _entry_name(port.name, names)
        )
        names.add(named[port.name])
    entries = list(held)
    for port, esi in new:
        entry = {"name": named[port.name], "esi": esi, "interface": port.name}
        if "pref" in port.set:
            entry["df-election"] = {"preference": port.set["pref"][0]}
        entries.append(entry)
    return entries


def without_lines(text):
    "A file's text without its lines of segments, the rest byte for byte."
    taken = read(text).taken
    lines = text.splitlines(True)
    return "".join(raw for n, raw in enumerate(lines, 1) if n not in taken)
