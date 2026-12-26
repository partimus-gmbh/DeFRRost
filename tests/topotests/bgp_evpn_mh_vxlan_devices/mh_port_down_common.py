# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The link of a segment's port that zebra holds down: what the kernel and what
zebra say of it.
"""

import json

from lib import topotest

from mh_devices_common import build, clear

REASON = "evpn-segment-not-covered"
# a pass over the segments' filters begins at most so long after a change
JUDGED_S = 30
AT_ONCE_S = 5


def member(leaf):
    return "%s-seg" % leaf.name


def link(leaf, name=None):
    "The link in the kernel: whether it is set up, and zebra's marks on it."
    shown = json.loads(leaf.cmd_raises("ip -j link show %s" % (name or member(leaf))))[
        0
    ]
    marks = [n for n in shown.get("altnames", []) if n.startswith("frr-held-")]
    return "UP" in shown["flags"], len(marks)


def reasons(leaf, name=None):
    "What holds the link down, by zebra."
    name = name or member(leaf)
    shown = json.loads(leaf.vtysh_cmd("show interface %s json" % name))[name]
    return shown.get("linkHeldDown", [])


HELD = ((False, 1), [REASON])
OPEN = ((True, 0), [])
DOWN = ((False, 0), [])


def _both(leaf):
    return link(leaf), reasons(leaf)


def is_now(leaf, want, limit=JUDGED_S):
    topotest.expect_within(
        lambda: _both(leaf), want, limit, "%s: the link of the port" % leaf.name
    )


def in_form(leaf, form):
    clear(leaf)
    build(leaf, form)


def mark(leaf):
    shown = json.loads(leaf.cmd_raises("ip -j link show %s" % member(leaf)))[0]
    return member(leaf), "frr-held-%d" % shown["ifindex"]
