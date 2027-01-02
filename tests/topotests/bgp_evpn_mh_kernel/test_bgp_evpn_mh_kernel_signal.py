#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
How a leaf tells the host by LACP to use the other leaf, with the filters that
zebra writes for it at the members of the leaf's bond. No daemon runs, each case
of mhsignal.py has a network namespace of its own.

That zebra writes them so, and reads them back, is in test_zebra_tc_kernel.c.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))


def run(case, **params):
    ns = "mhsignal%d" % os.getpid()
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        p = subprocess.run(
            ["ip", "netns", "exec", ns, sys.executable]
            + [os.path.join(CWD, "mhsignal.py"), case, json.dumps(params)],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    print(p.stdout, p.stderr)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout.splitlines()[-1])["steps"]


@pytest.mark.parametrize("rate", ["fast", "slow"])
def test_all_flows_move(rate):
    """The leaf in use gives the sign and the other takes it back, then the links
    of the one in use go. The host asks for a frame each second or each 30."""
    got = run("change", signal="sync", rate=rate, short=True, rows=True)
    for name in ("planned", "failure"):
        (st,) = got[name]
        for way in ("host_ms", "leaf_ms"):
            assert st[way] is not None and st[way] < 10000, (name, way, st)
        # each flow goes to one leaf at a time
        assert st["both_ms"] < 1000, (name, st)
    # a leaf that comes back with the sign gets nothing
    for st in got["back"]:
        assert st["nowhere_ms"] == 0 and st["leaves_up"] == [1, 1], st


@pytest.mark.parametrize("rows", ["first", 0.5, None])
def test_a_member_comes_and_goes(rows):
    """The sign outlasts the link of a member and its place in the bond. A new
    member needs it before the host uses that link, which takes some seconds."""
    got = run("member", rows=rows)
    new = got.pop("new")
    # no frame of the host, and one filter at each hook
    assert got == {name: [0, [1, 1]] for name in ("down", "up", "left", "back")}
    assert (new > 0) == (rows is None), new


def test_a_host_without_lacp():
    "It does not hear the sign, the kernel tells that nobody answers, a link helps."
    got = run("silent")
    heard, defaulted, expired = 0, 0x40, 0x80
    assert got["host without LACP"]["actor"] == defaulted
    assert got["out of sync"] is True
    assert got["down"] is True
    assert got["host with LACP"]["actor"] == heard
    st, after = got["it goes silent"]
    assert st["actor"] in (expired, defaulted)
    # three frames, one each second
    assert 1500 < after < 6000


def test_the_other_slow_protocols():
    """The same byte changes in marker frames, where it means nothing, and in
    those of Ethernet OAM. No match of flower tells them from LACP."""
    byte = [[18, 0xFF & ~0x38]]
    assert run("others") == {"lacp": byte, "marker": byte, "oam": byte, "lldp": []}
