# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the modules of the layer tests share: r2 (192.0.2.2) is a member of the
peer-group G of r1, and a leaf of r2 is written at G, at r2 itself or at
neither. steps() walks one leaf through every state at both layers, r2's
value under G's other one included.
"""

from neighbor_lib import R2, commit, neighbor, remove, session, stays_up, wait_for

GROUP = "/peer-group[name='G']"
MEMBER = "/neighbor[address='%s']" % R2


def write(r1, layer, path, value):
    """Commit value at the leaf path below layer ("group": G, "neighbor":
    r2), or remove the leaf where value is None."""
    if layer == "group":
        entry, kind, xpath = {"name": "G"}, "peer-group", GROUP
    else:
        entry, kind, xpath = {"address": R2}, "neighbor", MEMBER
    if value is None:
        remove(r1, xpath + "/" + path)
        return
    node = entry
    parts = path.split("/")
    for part in parts[:-1]:
        node[part] = {}
        node = node[part]
    node[parts[-1]] = value
    commit(r1, {kind: [entry]})


def steps(on, off):
    """The steps of a leaf with the values on and off: (layer, value
    written, None: removed; the value r2 resolves to, None: unset at both
    layers). Each layer has on, off and unset, r2 has each value under G's
    other one, and r2's removal gives G's value back."""
    return [
        ("group", on, on),
        ("neighbor", off, off),
        ("neighbor", None, on),
        ("group", off, off),
        ("neighbor", on, on),
        ("neighbor", None, off),
        ("group", None, None),
        ("neighbor", on, on),
        ("neighbor", off, off),
        ("neighbor", None, None),
    ]


def state_text(router):
    "What bgpd runs with, as the classic writer prints it (show bgp state-text)."
    return router.vtysh_cmd("show bgp state-text")


def state_line(r1, line, present):
    "A check: r1's bgpd runs with line (one line of the state text) or without it."

    def check():
        lines = [text.rstrip() for text in state_text(r1).splitlines()]
        if (line in lines) == present:
            return None
        return "r1's state text %s %r" % ("lacks" if present else "still has", line)

    return check


def reset_once(router, address, count):
    """A check: router's session to address is Established again after
    exactly count NOTIFICATIONs received in all."""

    def check():
        notes = session(router, address)["notes"]
        if notes != count:
            return "%s received %s NOTIFICATIONs from %s, not %s" % (
                router.name,
                notes,
                address,
                count,
            )
        state = neighbor(router, address).get("bgpState")
        if state != "Established":
            return "%s: the session to %s is %s" % (router.name, address, state)
        return None

    return check


def after_change(router, address, before, reset):
    """Wait for what a commit does to router's session to address: one
    reset (one NOTIFICATION more, then Established, and no second one a
    second later), or none (the same session, its uptime grows). before:
    session() before the commit."""
    if reset:
        wait_for(
            reset_once(router, address, before["notes"] + 1),
            "%s: no single reset" % router.name,
        )
        before = session(router, address)
    wait_for(
        stays_up(router, address, before, by_ms=1000),
        "%s: the session changed" % router.name,
    )
