# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
frr-bfd's configuration in a test: the MD-CLI paths of its entries and
profiles, and lines committed in one exclusive MD-CLI session.
"""

import shlex

from lib.md_cli import md_ok
from lib.mgmt_edit import refused, vtysh_lines

BFD = "/configure bfd"
L3VPN = '/configure services l3vpn "%s" bfd'


def l3vpn(name="default"):
    "The frr-bfd container of an l3vpn."
    return L3VPN % name


def single_hop(peer, ifname, vrf="default"):
    "A single hop entry: its peer's address and its interface."
    return '%s single-hop %s "%s"' % (l3vpn(vrf), peer, ifname)


def multi_hop(peer, source, vrf="default"):
    "A multi hop entry: its peer's address and its local address."
    return "%s multi-hop %s %s" % (l3vpn(vrf), peer, source)


def sbfd(name, vrf="default"):
    "An S-BFD entry."
    return '%s sbfd "%s"' % (l3vpn(vrf), name)


def profile(name):
    "A profile."
    return '%s profile "%s"' % (BFD, name)


def reflector(first):
    "An S-BFD reflector entry: its first discriminator."
    return "%s sbfd-reflector %d" % (BFD, first)


def xpath(path):
    """The xpath of a path of this module, and of a leaf below it: the
    words after the path, a container's name before its leaf's."""
    words = shlex.split(path)
    if words[:2] == ["/configure", "bfd"]:
        out, rest = "/frr-bfd:bfd", words[2:]
    else:
        assert words[:3] == ["/configure", "services", "l3vpn"], path
        out = "/frr-services:services/l3vpn[name='%s']/frr-bfd:bfd" % words[3]
        rest = words[5:]
    keys = {
        "profile": ("name",),
        "single-hop": ("address", "interface"),
        "multi-hop": ("address", "source-address"),
        "sbfd": ("name",),
        "sbfd-reflector": ("first-discriminator",),
    }
    # the list below the root takes its keys, the words after are leaves
    first = True
    while rest:
        name, rest = rest[0], rest[1:]
        out += "/" + name
        for key in keys.get(name, ()) if first else ():
            out += "[%s='%s']" % (key, rest[0])
            rest = rest[1:]
        first = False
    return out


def remove(path, leaf=None):
    """The line that removes a leaf of path, or path itself: nothing where
    it is not set."""
    if leaf is not None:
        path += " " + leaf
    return "edit remove " + xpath(path)


def commit(node, lines):
    "Commit lines in an exclusive MD-CLI session: every line must be accepted."
    return md_ok(
        node,
        ["edit-config exclusive"] + list(lines) + ["commit", "exit all", "quit-config"],
    )


def commit_refused(node, lines, message):
    "lines committed in an exclusive MD-CLI session must be refused with message."
    status, out = vtysh_lines(
        node,
        ["/!md-cli", "edit-config exclusive"] + list(lines) + ["commit", "quit-config"],
    )
    refused(node, "%s" % lines, status, out, message)


def setting(node, path, leaf, value=None):
    """Set a leaf of path to value, or remove it where value is None, in a
    commit of its own."""
    if value is None:
        return commit(node, [remove(path, leaf)])
    return commit(node, ["%s %s %s" % (path, leaf, value)])
