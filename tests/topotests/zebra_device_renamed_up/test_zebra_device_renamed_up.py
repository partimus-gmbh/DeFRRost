#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The kernel gives a device that is up another name, and its old name is free
for the next device. zebra finds an interface by its name and by its index,
and no two interfaces have one index: with the next message of each device
both are there, each with the index the kernel has for it.

r1 runs zebra alone. The devices are made by the tests, one kind at a time:
"port1" is renamed "port1old" while it is up, then

- a new "port1" comes and is set up, or
- "port1old" moves into the VRF RED, and a new "port1" comes after that.

Each test starts without either device and takes them away again.
"""

import os
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.mgmtd]

# what makes the nth device of a kind with the name %(dev)s
KINDS = {
    "bond": ["ip link add %(dev)s type bond mode active-backup"],
    "vlan": ["ip link add link trunk name %(dev)s type vlan id 10%(n)d"],
    "vxlan": [
        "ip link add %(dev)s type vxlan id 10%(n)d dstport 4789 local 10.0.0.1 nolearning"
    ],
    "bridge": ["ip link add %(dev)s type bridge"],
    "bridge-port": [
        "ip link add %(dev)s type dummy",
        "ip link set %(dev)s master br0",
    ],
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for line in (
        "ip link add RED type vrf table 30",
        "ip link add trunk type dummy",
        "ip link add br0 type bridge",
    ):
        r1.cmd_raises(line)
    for dev in ("RED", "trunk", "br0"):
        r1.cmd_raises("ip link set %s up" % dev)
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def r1(tgen):
    "r1 without the devices of a test, before it and after it."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    yield router
    for dev in ("port1old", "port1"):
        router.run("ip link del %s" % dev)


def check_index(router, wanted):
    "zebra has each device of wanted, {name: VRF}, in its VRF under the kernel's index."
    out = router.vtysh_cmd("show interface vrf all json", isjson=True)
    for dev, vrf in wanted.items():
        index = int(router.cmd_raises("cat /sys/class/net/%s/ifindex" % dev))
        got = out.get(dev, {})
        if (got.get("index"), got.get("vrfName")) != (index, vrf):
            return "%s: %s, the kernel has index %d in VRF %s" % (dev, got, index, vrf)
        if got.get("administrativeStatus") != "up":
            return "%s is not up: %s" % (dev, got)
    return None


def expect_index(tgen, router, **wanted):
    "zebra runs and gets to have each device of wanted right."
    _, result = topotest.run_and_expect(
        lambda: tgen.routers_have_failure() or check_index(router, wanted),
        None,
        count=20,
        wait=1,
    )
    assert not tgen.routers_have_failure(), tgen.errors
    assert result is None, result


def expect_queue_read(tgen, router, marker):
    "zebra runs and has read every link message up to now: one more is behind them."
    router.cmd_raises("ip link set dev trunk alias %s" % marker)

    def check():
        if tgen.routers_have_failure():
            return tgen.errors
        out = router.vtysh_cmd("show interface trunk json", isjson=True)
        got = out.get("trunk", {}).get("OsDescription")
        return None if got == marker else "trunk has the alias %s" % got

    _, result = topotest.run_and_expect(check, None, count=20, wait=1)
    assert not tgen.routers_have_failure(), tgen.errors
    assert result is None, result


def make(router, kind, n):
    "The nth device of the kind is port1 and up."
    for line in KINDS[kind]:
        router.cmd_raises(line % {"dev": "port1", "n": n})
    router.cmd_raises("ip link set dev port1 up")


@pytest.mark.parametrize("kind", KINDS)
def test_new_device_takes_the_old_name(tgen, r1, kind):
    "port1 renamed while up, a new port1 is up, then a message of the renamed one."
    make(r1, kind, 1)
    expect_index(tgen, r1, port1="default")
    r1.cmd_raises("ip link set dev port1 name port1old")
    make(r1, kind, 2)
    r1.cmd_raises("ip link set dev port1old alias renamed")
    r1.cmd_raises("ip link set dev port1 alias new")
    expect_index(tgen, r1, port1="default", port1old="default")


@pytest.mark.parametrize("kind", KINDS)
def test_renamed_device_moves_into_a_vrf(tgen, r1, kind):
    "port1 renamed while up, then put into RED: zebra runs, and a new port1 puts both right."
    make(r1, kind, 1)
    expect_index(tgen, r1, port1="default")
    r1.cmd_raises("ip link set dev port1 name port1old")
    r1.cmd_raises("ip link set dev port1old master RED")
    expect_queue_read(tgen, r1, kind)
    make(r1, kind, 2)
    r1.cmd_raises("ip link set dev port1old alias renamed")
    expect_index(tgen, r1, port1="default", port1old="RED")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
