#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What stops the overlay's broadcast at a segment's port that no filter covers.
No daemon runs, each case of mhdown.py has a network namespace of its own.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
FRAMES = 100
ALL = {"to_host": FRAMES, "from_host": FRAMES, "to_other_port": FRAMES}
SHUT = {"to_host": 0, "from_host": 0, "to_other_port": FRAMES}


def run(case, **params):
    ns = "mhdown%d" % os.getpid()
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        p = subprocess.run(
            ["ip", "netns", "exec", ns, sys.executable]
            + [os.path.join(CWD, "mhdown.py"), case, json.dumps(params)],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    print(p.stdout, p.stderr)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout.splitlines()[-1])["steps"]


@pytest.mark.parametrize("mode", ["active-backup", "802.3ad"])
def test_only_the_last_member_stops_it(mode):
    got = run("states", mode=mode)
    assert got.pop("bond_has_carrier") is False
    # a bundle of LACP without a partner uses one member, and gets on the other
    # what it does not take
    if mode == "802.3ad":
        for state in ("open", "one_member_down", "members_up_again"):
            assert got[state]["to_host"] == FRAMES, got
            got[state]["from_host"] = FRAMES
    want = {
        "open": ALL,
        "one_member_down": ALL,
        "members_down": SHUT,
        "members_up_again": ALL,
        "bond_down": SHUT,
    }
    assert got == want


def test_nothing_passes_once_the_member_is_down():
    got = run("moment")
    assert got["late"] == [0] * 20, got
    assert max(got["back_ms"]) < 2000, got


def test_a_name_marks_a_link():
    got = run("mark")
    name = [got.pop("name")]
    assert got == {
        "none": [],
        "twice": True,
        "down": name,
        "up_after_the_bond": False,
        "left": name,
        "up_in_the_bond": True,
        "joined": name,
        "taken": [],
    }
