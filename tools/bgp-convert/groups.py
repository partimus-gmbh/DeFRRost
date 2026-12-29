# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The lines of the VRRP groups of an interface (vrrp 5 ip 10.0.2.16). No
daemon has these commands: a gateway of a bridge domain is an anycast set
of the services with redundancy-mode vrrp. Nothing takes a group's place
by itself, so its lines are left out and each is told.

A line is left out only if it was a command: one of COMMANDS, below an
interface. Any other line with vrrp is left for the loader to refuse.
"""

import collections
import ipaddress
import re

import classic

NOTE = "dropped, FRR has no VRRP groups on an interface"

PRIORITY = range(1, 255)
INTERVAL = range(10, 40951)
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
    (("checksum-with-ipv4-pseudoheader",), YES + NO),
)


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


def _is_group(line):
    """Whether a line below an interface was a command of a group. A word may
    be shortened, as for the CLI, while one command alone has it."""
    words = line.split()
    no = bool(words) and "no".startswith(words[0])
    words = words[int(no) :]
    found = [
        tail
        for tail, forms in COMMANDS
        if no in forms
        and len(words) == 2 + len(tail)
        and all(map(_takes, ("vrrp", range(1, 256)) + tail, words))
    ]
    return len(found) == 1


def read(text):
    """The lines of groups in a file's text: {line number: the line}. What
    is below the divider is the section's, not a line of a daemon."""
    return {
        lineno: raw.strip()
        for lineno, raw, ifname in classic.interface_lines(text)
        if ifname is not None and _is_group(raw)
    }


def without_lines(text, taken):
    """The text of a file without the lines taken from it, the rest byte for
    byte. text may be converted already: a line that only comes to stand below
    an interface because the block between them is gone was not taken, and
    stays."""
    left = collections.Counter(taken.values())
    drop = set()
    for lineno, line in read(text).items():
        if left[line]:
            left[line] -= 1
            drop.add(lineno)
    lines = text.splitlines(True)
    return "".join(raw for n, raw in enumerate(lines, 1) if n not in drop)
