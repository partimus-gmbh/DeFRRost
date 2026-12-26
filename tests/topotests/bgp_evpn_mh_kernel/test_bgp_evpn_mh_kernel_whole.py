#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
When the kernel's bond is whole again after the links of its members were gone,
and what it shows while they are. No daemon runs, each case of mhwhole.py has a
network namespace of its own.

That a bond with LACP can stay without an aggregator if it has not seen a member
go is pinned in test_bgp_evpn_mh_kernel.py. It is chance, some of a hundred times,
so here is what never leads there.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
ROUNDS = 12


def run(case, **params):
    ns = "mhwhole%d" % os.getpid()
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        p = subprocess.run(
            ["ip", "netns", "exec", ns, sys.executable]
            + [os.path.join(CWD, "mhwhole.py"), case, json.dumps(params)],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    print(p.stdout, p.stderr)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout.splitlines()[-1])["steps"]


@pytest.mark.parametrize("members", [1, 2])
@pytest.mark.parametrize("gap", [0, 60])
def test_a_loss_that_was_seen(members, gap):
    "LACP: the members go and are seen to, whatever happens to the bond then."
    got = run(
        "stays", mode="802.3ad", members=members, how="held", gap=gap, rounds=ROUNDS
    )
    assert (got["stays"], got["unseen"]) == (0, 0), got


@pytest.mark.parametrize("ends", ["m", "e"], ids=["seen", "by-the-host"])
def test_while_the_bond_picks_its_aggregator(ends):
    """LACP: in the seconds after the bond is set up its member goes and returns
    when the bond has seen it, or the host's end is gone for a moment."""
    got = run("opened", ends=ends, driver=ends == "m", step=200)
    assert (got["stays"], got["tried"]) == ([], 20), got


@pytest.mark.parametrize("miimon", [0, 100])
def test_active_backup_needs_nothing(miimon):
    got = run(
        "stays", mode="active-backup", members=2, miimon=miimon, gap=0, rounds=ROUNDS
    )
    assert (got["stays"], got["unseen"]) == (0, ROUNDS), got


@pytest.mark.parametrize("members", [1, 2])
@pytest.mark.parametrize(
    "mode,miimon", [("active-backup", 0), ("active-backup", 100), ("802.3ad", 100)]
)
def test_what_a_bond_shows_without_a_link(mode, miimon, members):
    "Without link monitoring it has its carrier for good, and says nothing."
    got = run("down", mode=mode, members=members, miimon=miimon)
    assert got["carrier"] is (miimon == 0), got
    bond = [line for line in got["told"] if line.startswith("b0 ")]
    assert bond == ([] if miimon == 0 else ["b0 up none aggregator=0"]), got
