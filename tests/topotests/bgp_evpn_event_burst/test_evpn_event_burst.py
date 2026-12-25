#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What zebra's own writes bring back from the kernel does not overrun zebra.

The kernel sends an event for each row of its forwarding tables that zebra
writes or deletes, and does not say that zebra did it: two for a remote MAC,
one of the bridge and one of the VXLAN device. zebra stops when it loses an
event.

r1 and r2 are VTEPs with iBGP between them, for the VNI 100. r2 has HOSTS
MACs. zebra of r1 asks for a receive buffer (-s) that holds the events of
about a quarter of them. All of them go at once when r1 loses the next hop.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

HOSTS = 4000
# the kernel doubles it (socket(7)) and charges each of the events 960 bytes
BUFFER = 1048576


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for name, size in (("r1", BUFFER), ("r2", None)):
        router = tgen.gears[name]
        for command in (
            "ip link add br0 type bridge stp_state 0 vlan_filtering 1"
            " vlan_default_pvid 0 mcast_snooping 0 ageing_time 8640000",
            "ip link set br0 addrgenmode none",
            "ip link set br0 up",
            "ip link add p1 type dummy",
            "ip link set p1 master br0 addrgenmode none",
            "ip link set p1 up",
            "bridge vlan add vid 10 dev p1",
            "ip link add vxlan100 type vxlan id 100 dstport 4789 local 10.0.0.%s"
            " nolearning" % name[1],
            "ip link set vxlan100 master br0 addrgenmode none",
            "bridge link set dev vxlan100 learning off",
            "bridge vlan add vid 10 pvid untagged dev vxlan100",
            "ip link set vxlan100 up",
        ):
            router.cmd_raises(command)
        zebra = ("zebra", "-s %d" % size) if size else ("zebra", "")
        router.load_frr_config(extra_daemons=[("bgpd", "--model"), zebra])
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def rows(router):
    "The kernel's rows for the hosts, of the bridge and of the VXLAN device."
    out = router.cmd("bridge fdb show dev vxlan100 | grep -c '^00:00:01'")
    return int(out.strip() or 0)


def rows_are(router, zebra, wanted):
    "Wait for so many rows. The process zebra has to live all the time."

    def check():
        if not zebra.running():
            return "zebra ended"
        return rows(router)

    _, got = topotest.run_and_expect(check, wanted, count=60, wait=1)
    assert got == wanted, "%s, wanted %d rows" % (got, wanted)


def test_burst_of_own_writes():
    "The MACs of r2 come, go together with the next hop, and come again."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    zebra = r1.claim_locked_pidfile("/var/run/frr/zebra.pid")
    assert zebra

    path = os.path.join(tgen.logdir, "r2", "hosts")
    with open(path, "w", encoding="ascii") as batch:
        for i in range(HOSTS):
            batch.write(
                "fdb add 00:00:01:00:%02x:%02x dev p1 vlan 10 master dynamic\n"
                % (i >> 8, i & 255)
            )
    r2.cmd_raises("bridge -batch %s" % path)
    rows_are(r1, zebra, 2 * HOSTS)

    for _ in range(3):
        r1.cmd_raises("ip link set r1-eth0 down")
        rows_are(r1, zebra, 0)
        r1.cmd_raises("ip link set r1-eth0 up")
        rows_are(r1, zebra, 2 * HOSTS)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
