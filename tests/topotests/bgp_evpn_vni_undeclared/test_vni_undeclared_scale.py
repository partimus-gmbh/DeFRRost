#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
4,000 VNIs that nobody declares, on one single VXLAN device. The other devices
are in conftest.py.
"""

import os
import subprocess
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import get_topogen
from lib.topolog import logger
from vni_undeclared_common import (
    LIST,
    UNDECLARED,
    expect,
    expect_list,
    in_show,
    in_tree,
    log,
    logged,
    quiet,
    run,
    single_device_commands,
    vlan_commands,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


FIRST, COUNT = 20001, 4000
MANY = set(range(FIRST, FIRST + COUNT))
# come and go while the tree is read, below and behind the others
MOVING = {vid: 10000 + vid if vid % 2 else 30000 + vid for vid in range(4010, 4050)}


def test_4000_vnis(r1):
    """They come 100 VLANs at a time: each is in the log once and in the list
    once. A read of the services tree while others come and go has each of them
    once, whatever the walk's pauses do."""
    want = sorted(UNDECLARED)
    expect(lambda: sorted(set(logged(r1)) & set(want)), want, "VNIs in the log", 26)
    quiet()
    since = len(log(r1))
    commands = single_device_commands("vxlan1", "br1", 4791)
    for vid in range(2, 2 + COUNT, 100):
        commands += vlan_commands("vxlan1", "br1", vid, FIRST + vid - 2, 100)
    run(r1, commands)
    everything = {**LIST, **{vni: ["vxlan1"] for vni in MANY}}
    # not compared by the helper: a difference would print 4,000 entries
    expect(lambda: len(in_show(r1)), len(everything), "how many the show has")
    assert in_show(r1) == everything
    start = time.monotonic()
    tree = in_tree(r1)
    logger.info("the services tree with 4,000 VNIs: %.2f s", time.monotonic() - start)
    r1.vtysh_cmd("debug northbound events", daemon="zebra")
    at = len(log(r1))
    tree = in_tree(r1)
    r1.vtysh_cmd("no debug northbound events", daemon="zebra")
    pauses = log(r1)[at:].count("yielding after")
    logger.info("zebra's walk paused %d times", pauses)
    assert len(tree) == len(everything), "how many the services tree has"
    assert tree == everything
    expect(lambda: len(logged(r1, since)), COUNT, "how many are in the log", count=30)
    assert set(logged(r1, since)) == MANY
    cpu = r1.vtysh_cmd("show event cpu", daemon="zebra").splitlines()
    logger.info("the time of a look:\n%s", "\n".join(l for l in cpu if "look" in l))

    lines = []
    for _ in range(3):
        for vid, vni in MOVING.items():
            lines += vlan_commands("vxlan1", "br1", vid, vni)
        lines.append("sleep 1.5")
        for vid, vni in MOVING.items():
            lines.append(
                "bridge vlan del dev vxlan1 vid %d tunnel_info id %d" % (vid, vni)
            )
        lines.append("sleep 1.5")
    writer = r1.popen(["sh", "-e", "-c", "\n".join(lines)], stderr=subprocess.PIPE)
    reads, met = 0, set()
    try:
        while writer.poll() is None or not reads:
            tree = in_tree(r1)
            missing = sorted(MANY - set(tree))
            assert not missing, "read %d: %d missing" % (reads, len(missing))
            assert set(tree) <= MANY | UNDECLARED | set(MOVING.values())
            met |= set(tree) & set(MOVING.values())
            reads += 1
    finally:
        _, error = writer.communicate(timeout=60)
    assert writer.returncode == 0, error
    assert met, "no read had one of those that come and go"
    logger.info("%d reads of the services tree beside the changes", reads)
    expect_list(r1, everything, "those that came are gone")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
