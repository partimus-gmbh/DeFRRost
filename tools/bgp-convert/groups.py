# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The lines of the VRRP groups of an interface (vrrp 5 ip 10.0.2.16) as entries
of /frr-vrrp:vrrp in the section of the file. No daemon has these commands.

An entry says what vrrpd did with the lines. They count in their order, and
the group is what they come to at the end of the file. A line that vrrpd had
no use for is told and left out. A group that no entry can hold is refused.

A line is taken only if it was a command: one of COMMANDS below an interface,
or one of GLOBALS. Any other line with vrrp is left for the loader to refuse.
"""

import collections
import ipaddress
import re

import classic
import es

TOP = "frr-vrrp:vrrp"
MODULE = "frr-vrrp:"

PRIORITY = range(1, 255)
INTERVAL = range(10, 40951)
CHECKSUM = "checksum-with-ipv4-pseudoheader"
# what follows "vrrp" and the VRID: the words, and whether the command is one
# without a "no" in front, with it, or both. A range is a number of it, an
# address class an address
YES, NO = (False,), (True,)
COMMANDS = (
    ((), YES + NO),
    (("version", range(2, 4)), YES + NO),
    (("shutdown",), YES + NO),
    (("priority", PRIORITY), YES + NO),
    (("priority",), NO),
    (("advertisement-interval", INTERVAL), YES + NO),
    (("advertisement-interval",), NO),
    (("ip", ipaddress.IPv4Address), YES + NO),
    (("ipv6", ipaddress.IPv6Address), YES + NO),
    (("preempt",), YES + NO),
    ((CHECKSUM,), YES + NO),
)
# the commands of no interface, behind "vrrp"
GLOBALS = (
    (("autoconfigure",), YES + NO),
    (("autoconfigure", "version", range(2, 4)), YES + NO),
    (("default", "priority", PRIORITY), YES + NO),
    (("default", "advertisement-interval", INTERVAL), YES + NO),
    (("default", "preempt"), YES + NO),
    (("default", "shutdown"), YES + NO),
    (("default", CHECKSUM), YES + NO),
)
# what a group has that sets nothing, in vrrpd and in the model
DEFAULTS = {
    "version": 3,
    "shutdown": False,
    "priority": 100,
    "advertisement-interval": 1000,
    "preempt": True,
    CHECKSUM: True,
}

GONE = "takes the group away, no entry is made of the lines in front of it"
REPLACED = "dropped, line %d says it again and that one counts"
TAKEN_BACK = "dropped, line %d takes the address back"
TAKES_BACK = "takes the address of line %d back, the entry is without it"
NO_SUCH = "dropped, the group has not this address"
CUT = "vrrpd cut the interval to %d ms, the entry has that"
NO_CHECKSUM = (
    "dropped, vrrpd used the setting for IPv4 addresses at version 3 alone, which "
    "the group has not"
)
NO_IPV6 = "dropped, version 2 had no IPv6: vrrpd never served the address"
NO_RA = (
    "vrrpd sent router advertisements while it was master, the entry sends none: "
    "ipv6 router-advertisement of the group turns them on"
)
ON_SVI = (
    "anycast %s of vpls %s has %s too: if %s is the interface of that bridge "
    "domain, the group waits as long as the set has it"
)
ON_INTERFACE = (
    "%s has the address itself (line %d): the group waits as long as it has it"
)
AUTO_OFF = "dropped, nothing made groups by itself"
UNUSED = "dropped, no group of the file took the default"

IFNAME = "no device can have the interface's name"
NO_ADDRESS = "the group has no address that vrrpd served, an entry needs one"
NO_GATEWAY = "no host can have the address as its gateway"
NO_LINK_LOCAL = "an entry needs an fe80:: address beside its IPv6 addresses"
LINK_LOCALS = "an entry has one fe80:: address, line %d gives the group another one"
SECONDS = "version 2 advertises whole seconds, an entry cannot have %d ms"
MANY = "an entry has at most 255 %s addresses"
AUTO = (
    "the groups came from the devices of the machine, which the file does not "
    "name: write each into the file"
)
TAKEN = (
    "group %d on %s has no line of its own for the setting: write one for each such "
    "group, the file does not say which of them took the default"
)
NOT_A_LIST = "the groups in the section of the file are no list of entries"
HAS_GROUP = "the section of the file has the group already"
SHARED = "group %s on %s has %s too, it can belong to one group of an interface"


def _takes(token, word):
    "Whether the CLI takes word for a token of a command."
    if isinstance(token, str):
        return token.startswith(word)
    if isinstance(token, range):
        return bool(re.fullmatch(r"[+-]?[0-9]{1,18}", word)) and int(word) in token
    try:
        token(word)
    except ValueError:
        return False
    return "%" not in word


def _command(line, prefix, commands):
    """The command of a line: (whether it has a "no", its words behind the
    prefix in full, with the values), or None. A word may be shortened, as
    for the CLI, while one command alone has it."""
    words = line.split()
    no = bool(words) and "no".startswith(words[0])
    words = words[int(no) :]
    found = [
        prefix + tail
        for tail, forms in commands
        if no in forms
        and len(words) == len(prefix) + len(tail)
        and all(map(_takes, prefix + tail, words))
    ]
    if len(found) != 1:
        return None
    return no, [
        token
        if isinstance(token, str)
        else int(word)
        if isinstance(token, range)
        else token(word)
        for token, word in zip(found[0], words)
    ]


class _Group:
    "What the lines of one group come to: each value with its line."

    def __init__(self, ifname, number, lineno):
        self.ifname = ifname
        self.number = number
        self.lineno = lineno
        self.own = {}
        self.ipv4 = {}
        self.ipv6 = {}

    def get(self, name):
        "The value of a setting and its line."
        return self.own.get(name, (DEFAULTS[name], self.lineno))


class Lines:
    """What was read: the lines taken {line number: the line}, the entries
    [(the line of the first one, the entry)], and the notes and refusals as
    (the line number, the line, why)."""

    def __init__(self):
        self.taken = {}
        # the addresses of the interfaces: {(interface, address): line number}
        self.addresses = {}
        self.entries = []
        self.notes = []
        self.refusals = []

    def note(self, lineno, why):
        self.notes.append((lineno, self.taken[lineno], why))

    def refuse(self, lineno, why):
        self.refusals.append((lineno, self.taken[lineno], why))


def _change(res, held, key, lineno, no, words):
    "One line of the group key: held is {key: its _Group}."
    name = words[0] if words else "version"
    if no and name == "version":
        if held.pop(key, None):
            res.note(lineno, GONE)
        return
    if no and name in ("ip", "ipv6"):
        addresses = {}
        if key in held:
            addresses = held[key].ipv4 if name == "ip" else held[key].ipv6
        given = addresses.pop(words[1], None)
        if given is None:
            res.note(lineno, NO_SUCH)
        else:
            res.note(given, TAKEN_BACK % lineno)
            res.note(lineno, TAKES_BACK % given)
        return
    group = held.setdefault(key, _Group(key[0], key[1], lineno))
    before = group.own.get(name)
    if name == "ip":
        group.ipv4.setdefault(words[1], lineno)
    elif name == "ipv6":
        group.ipv6.setdefault(words[1], lineno)
    elif isinstance(DEFAULTS[name], bool):
        group.own[name] = (not no, lineno)
    else:
        # the number without a version sets the default one
        value = words[1] if len(words) > 1 and not no else DEFAULTS[name]
        group.own[name] = (value, lineno)
    if before and before[0] != group.own[name][0]:
        res.note(before[1], REPLACED % lineno)


def _defaults(res, lines, groups):
    """The lines of vrrp default: [(line number, no, the setting, its value)].
    vrrpd gave them to the groups that it made after it had read them. When it
    made a group the file does not say, but not before the group's first line:
    a default that is replaced in front of that line is one of no group."""
    for at, (lineno, no, name, value) in enumerate(lines):
        if isinstance(DEFAULTS[name], bool):
            value = not no
        elif no:
            value = DEFAULTS[name]
        replaced = min(
            (n for n, _, other, _ in lines[at + 1 :] if other == name), default=None
        )
        took = [
            g
            for g in groups
            if name not in g.own and not (replaced and replaced < g.lineno)
        ]
        if value == DEFAULTS[name] or not took:
            res.note(lineno, UNUSED)
        else:
            res.refuse(lineno, TAKEN % (took[0].number, took[0].ifname))


def _own_address(line):
    "The address that a line gives to its interface or takes away, or None."
    words = line.split()
    words = words[words[:1] == ["no"] :]
    if len(words) < 3 or words[0] not in ("ip", "ipv6"):
        return None
    if not "address".startswith(words[1]):
        return None
    try:
        return ipaddress.ip_interface(words[2]).ip
    except ValueError:
        return None


def _is_gateway(address):
    "Whether the model takes the address for one that hosts can have."
    if address.version == 4:
        first = address.packed[0]
        return not (
            first in (0, 127)
            or 224 <= first <= 239
            or address == ipaddress.IPv4Address("255.255.255.255")
        )
    if address.is_multicast or int(address) in (0, 1):
        return False
    # the model goes by the text: ::ffff: is an IPv4-mapped address, and others
    return not (address.ipv4_mapped or address.packed[:10] == bytes(8) + b"\xff\xff")


def _addresses(res, group, addresses):
    "The list entries of the addresses of a family."
    for address, lineno in addresses.items():
        if not _is_gateway(address):
            res.refuse(lineno, NO_GATEWAY)
    return [{"ip": str(address)} for address in addresses]


def _ipv6(res, group):
    "The container of the IPv6 addresses."
    local = [a for a in group.ipv6 if str(a).startswith("fe80:")]
    if not local:
        res.refuse(min(group.ipv6.values()), NO_LINK_LOCAL)
        return {}
    for other in local[1:]:
        res.refuse(group.ipv6[other], LINK_LOCALS % group.ipv6[local[0]])
    if len(group.ipv6) > 255:
        res.refuse(group.lineno, MANY % "IPv6")
    res.note(min(group.ipv6.values()), NO_RA)
    more = {a: n for a, n in group.ipv6.items() if a not in local}
    out = {"link-local": str(local[0])}
    if more:
        out["address"] = _addresses(res, group, more)
    return out


def _entry(res, group):
    "The entry of a group, its notes and refusals to res."
    version = group.get("version")[0]
    if version == 2:
        for lineno in group.ipv6.values():
            res.note(lineno, NO_IPV6)
        group.ipv6 = {}
    if not es.IFNAME.fullmatch(group.ifname):
        res.refuse(group.lineno, IFNAME)
    out = {"interface": group.ifname, "group-id": group.number}
    if group.get("shutdown")[0]:
        out["admin-state"] = "disable"
    if group.get("priority")[0] != DEFAULTS["priority"]:
        out["priority"] = group.get("priority")[0]
    if not group.get("preempt")[0]:
        out["preempt"] = False

    interval, lineno = group.get("advertisement-interval")
    if interval % 10:
        interval -= interval % 10
        res.note(lineno, CUT % interval)
    if version == 2 and interval % 1000:
        res.refuse(lineno, SECONDS % interval)
    if interval != DEFAULTS["advertisement-interval"]:
        out["advertisement-interval"] = interval // 10

    checksum, lineno = group.get(CHECKSUM)
    if not checksum and version == 3 and group.ipv4:
        out["checksum-ipv4-pseudo-header"] = False
    elif not checksum:
        res.note(lineno, NO_CHECKSUM)

    if not group.ipv4 and not group.ipv6:
        res.refuse(group.lineno, NO_ADDRESS)
    if group.ipv4:
        if len(group.ipv4) > 255:
            res.refuse(group.lineno, MANY % "IPv4")
        out["ipv4"] = {"address": _addresses(res, group, group.ipv4)}
        if version == 2:
            out["ipv4"]["version"] = "2"
    if group.ipv6:
        out["ipv6"] = _ipv6(res, group)
    for address, lineno in list(group.ipv4.items()) + list(group.ipv6.items()):
        own = res.addresses.get((group.ifname, address))
        if own is not None:
            res.note(lineno, ON_INTERFACE % (group.ifname, own))
    return out


def tree(text):
    """The groups in the classic text of a file, as Lines. What is below the
    divider is the section's, not a line of a daemon."""
    res = Lines()
    held, defaults = {}, []
    # a global command leaves the interface whose block it stands in
    left = False
    for lineno, raw, ifname in classic.interface_lines(text):
        if raw.split()[:1] in (["interface"], ["int"]):
            left = False
        found = _command(raw, ("vrrp",), GLOBALS)
        if found:
            left = True
            res.taken[lineno] = raw.strip()
            no, words = found
            if words[1] == "default":
                defaults.append((lineno, no, words[2], words[-1]))
            elif no:
                res.note(lineno, AUTO_OFF)
            else:
                res.refuse(lineno, AUTO)
            continue
        if ifname is None or left:
            continue
        found = _command(raw, ("vrrp", range(1, 256)), COMMANDS)
        if found:
            res.taken[lineno] = raw.strip()
            no, words = found
            _change(res, held, (ifname, words[1]), lineno, no, words[2:])
        elif _own_address(raw):
            res.addresses[(ifname, _own_address(raw))] = lineno
            if raw.split()[0] == "no":
                del res.addresses[(ifname, _own_address(raw))]
    _defaults(res, defaults, list(held.values()))
    for group in held.values():
        res.entries.append((group.lineno, _entry(res, group)))
    return res


def _get(node, name, module=MODULE, kind=None):
    "A member of a node, with or without its module, or an empty kind."
    value = None
    if isinstance(node, dict):
        value = node.get(name, node.get(module + name))
    if kind is not None and not isinstance(value, kind):
        return kind()
    return value


def _same_text(value):
    "An address or a MAC in the one way to write it."
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return str(value).lower()


def _uses(entry):
    """What an entry has for itself on its interface: a number for each
    election, the MACs that its devices get, and its addresses."""
    ipv4, ipv6 = _get(entry, "ipv4", kind=dict), _get(entry, "ipv6", kind=dict)
    local = _get(ipv6, "link-local")
    addresses = [_get(a, "ip") for a in _get(ipv4, "address", kind=list)]
    over = bool(addresses) and _get(ipv4, "advertisement-family") == "ipv6"
    macs = {}
    for family, node in ((1, ipv4), (2, ipv6)):
        mac = _get(node, "mac") or "auto"
        if mac == "auto":
            mac = "00:00:5e:00:%02x:%02x" % (family, int(_get(entry, "group-id")))
        macs[family] = mac
    uses = []
    if addresses and not over:
        uses.append("number %s for IPv4" % _get(entry, "group-id"))
    if addresses:
        uses.append("MAC " + _same_text(macs[2 if macs[1] == "ipv6" else 1]))
    if local or over:
        uses.append("number %s for IPv6" % _get(entry, "group-id"))
        uses.append("MAC " + _same_text(macs[2]))
    if local:
        addresses.append(local)
    addresses += [_get(a, "ip") for a in _get(ipv6, "address", kind=list)]
    return uses + ["address " + _same_text(a) for a in addresses]


def _sets(section):
    """What each gateway set of the section has: [(its name, its bridge
    domain, what it has)]."""

    def get(node, name, kind=None):
        return _get(node, name, "frr-services:", kind)

    out = []
    for vpls in get(section.get(es.TOP), "vpls", list):
        for one in get(get(vpls, "irb", dict), "anycast", list):
            ipv4, ipv6 = get(one, "ipv4", list), get(one, "ipv6", dict)
            addresses = ipv4 + get(ipv6, "address", list)
            if get(ipv6, "link-local"):
                addresses.append(get(ipv6, "link-local"))
            has = ["address " + _same_text(a) for a in addresses]
            has.append("MAC " + _same_text(get(one, "mac")))
            if get(one, "redundancy-mode") == "vrrp":
                vrrp = get(one, "vrrp", dict)
                family = get(get(vrrp, "ipv4", dict), "advertisement-family")
                if ipv4 and family != "ipv6":
                    has.append("number %s for IPv4" % get(vrrp, "group-id"))
                if ipv6 or ipv4 and family == "ipv6":
                    has.append("number %s for IPv6" % get(vrrp, "group-id"))
            out.append((get(one, "name"), get(vpls, "name"), has))
    return out


def join(res, section):
    """The groups of the section with those of the lines behind them: the
    value of the member TOP, or None where the lines make none. Adds to the
    notes and the refusals of res. The section does not say which interface
    is a bridge domain's: a gateway set that has the same is told alone."""
    if not res.entries:
        return None
    vrrp, name = section.get(TOP, {}), "group"
    if isinstance(vrrp, dict) and MODULE + name in vrrp:
        name = MODULE + name
    held = vrrp.get(name, []) if isinstance(vrrp, dict) else None
    try:
        if not isinstance(held, list):
            raise TypeError
        users = [
            ((str(_get(e, "interface")), int(_get(e, "group-id"))), set(_uses(e)))
            for e in held
        ]
    except (TypeError, ValueError):
        res.refuse(res.entries[0][0], NOT_A_LIST)
        return None
    sets = _sets(section)
    for lineno, entry in res.entries:
        key = (entry["interface"], entry["group-id"])
        uses = _uses(entry)
        for (ifname, number), theirs in users:
            shared = [use for use in uses if use in theirs]
            if (ifname, number) == key:
                res.refuse(lineno, HAS_GROUP)
            elif ifname == key[0] and shared:
                res.refuse(lineno, SHARED % (number, ifname, shared[0]))
        users.append((key, set(uses)))
        for anycast, vpls, theirs in sets:
            shared = [use for use in uses if use in theirs]
            if shared:
                res.note(lineno, ON_SVI % (anycast, vpls, shared[0], key[0]))
    return dict(vrrp, **{name: held + [entry for _, entry in res.entries]})


def without_lines(text, lines):
    """The text of a file without the lines taken from it, the rest byte for
    byte. text may be converted already: a line that only comes to stand below
    an interface because the block between them is gone was not taken, and
    stays."""
    left = collections.Counter(lines.taken.values())
    drop = set()
    for lineno, line in tree(text).taken.items():
        if left[line]:
            left[line] -= 1
            drop.add(lineno)
    raws = text.splitlines(True)
    return "".join(raw for n, raw in enumerate(raws, 1) if n not in drop)
