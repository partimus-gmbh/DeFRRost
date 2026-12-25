# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
frr-key-chain's key chains in a test: the MD-CLI lines of a key and of a
deletion, committed in one exclusive MD-CLI session.
"""

from lib.md_cli import md_ok
from lib.mgmt_edit import datastore, refused, vtysh_lines

CHAINS = "/configure key-chains"


def chain(name):
    "The path of a chain."
    return '%s key-chain "%s"' % (CHAINS, name)


def key(name, key_id, algorithm=None, string=None, send=None, accept=None):
    """The lines that set key key_id of chain name: those of the arguments
    given. send and accept are lifetimes: (start, end), an end of None for
    none, or (start, "duration", seconds); a start of None for none. Times
    are date-and-time strings."""
    at = "%s key %d" % (chain(name), key_id)
    lines = []
    if algorithm is not None:
        lines.append("%s algorithm %s" % (at, algorithm))
    if string is not None:
        lines.append('%s key-string "%s"' % (at, string))
    for which, span in (("send-lifetime", send), ("accept-lifetime", accept)):
        if span is None:
            continue
        if span[0] is not None:
            lines.append('%s %s start "%s"' % (at, which, span[0]))
        if len(span) == 3:
            lines.append("%s %s duration %d" % (at, which, span[2]))
        elif span[1] is not None:
            lines.append('%s %s end-time "%s"' % (at, which, span[1]))
    return lines


def delete(name, key_id=None, leaf=None):
    """The line that deletes a chain, one key of it, or a leaf of that key
    (words of its path, as "accept-lifetime duration")."""
    if key_id is None:
        return "delete " + chain(name)
    if leaf is None:
        return "delete %s key %d" % (chain(name), key_id)
    return "delete %s key %d %s" % (chain(name), key_id, leaf)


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


def names(node):
    "The names of the chains in running."
    data = datastore(node, "running", "/frr-key-chain:key-chains")
    held = data.get("frr-key-chain:key-chains", {}).get("key-chain", [])
    return sorted(entry["name"] for entry in held)
