#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Hosts that are on a bridge before zebra has their bridge domain: they are
silent, so zebra has to read them from the kernel. The kernel gives the table of
the whole bridge only. All bridge domains that wait at a time share one read.

One router without a peer: a VLAN-aware bridge with one VXLAN device for all
VNIs, and an access port with one host in each VLAN. The tests run in this order.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.common_config import (  # noqa: E402
    kill_router_daemons,
    start_router_daemons,
)
from lib.mgmt_edit import edits_ok  # noqa: E402
from lib.topogen import Topogen  # noqa: E402

pytestmark = [pytest.mark.evpn, pytest.mark.mgmtd]

VNIS = range(1, 101)
VNI, VID = 10000, 100
SERVICES = "/frr-services:services"
# one read when the first of them asks, one for all that asked while it ran
SHARED = 2


def host(i):
    "The host in the VLAN of the i-th bridge domain."
    return "02:00:00:00:00:%02x" % i


def bridge_domains(numbers):
    "Bridge domains in a domain that uses the default VRF."
    return {
        "frr-services:services": {
            "domain": [
                {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
            ],
            "vpls": [
                {
                    "name": "bd%d" % i,
                    "domain": [{"name": "dc", "evpn": {"vni": VNI + i}}],
                }
                for i in numbers
            ],
        }
    }


def declare(router, numbers):
    "These bridge domains in one commit. A line of vtysh takes some of them only."
    edits_ok(
        router,
        [
            ("merge", SERVICES, bridge_domains(numbers[at : at + 10]))
            for at in range(0, len(numbers), 10)
        ],
    )


@pytest.fixture(scope="module", name="r1")
def fixture_r1(request):
    "The router with the bridge and its hosts, and no bridge domain."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    router = tgen.gears["r1"]
    vids = "%d-%d" % (VID + VNIS[0], VID + VNIS[-1])
    vnis = "%d-%d" % (VNI + VNIS[0], VNI + VNIS[-1])
    for cmd in (
        "ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0 stp_state 0",
        "ip link add vxlan0 type vxlan dstport 4789 local 10.0.0.1 nolearning external",
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on learning off",
        "bridge vlan add dev vxlan0 vid %s" % vids,
        "bridge vlan add dev vxlan0 vid %s tunnel_info id %s" % (vids, vnis),
        "ip link add acc0 type dummy",
        "ip link set acc0 master br0 addrgenmode none",
        "bridge vlan add dev acc0 vid %s" % vids,
        "ip link set br0 up",
        "ip link set vxlan0 up",
        "ip link set acc0 up",
    ):
        router.cmd_raises(cmd)
    for i in VNIS:
        router.cmd_raises(
            "bridge fdb add %s dev acc0 master static vlan %d" % (host(i), VID + i)
        )
    router.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["mgmtd", "zebra"])
    tgen.start_router()
    yield router
    tgen.stop_topology()


def missing(router, numbers):
    "The bridge domains whose host zebra does not have, None when it has all."
    out = router.vtysh_cmd("show evpn mac vni all json", isjson=True)
    lost = [
        i
        for i in numbers
        if out.get(str(VNI + i), {}).get("macs", {}).get(host(i), {}).get("type")
        != "local"
    ]
    return "no host in %s" % lost if lost else None


def has_hosts(router, numbers):
    "zebra gets to know the hosts of these bridge domains."
    _, result = topotest.run_and_expect(
        lambda: missing(router, numbers), None, count=30, wait=1
    )
    assert result is None, result


def reads(router):
    "What zebra shows of the reads, once none runs."

    def rest():
        got = router.vtysh_cmd("show evpn json", isjson=True).get("hostReads", {})
        return got if got.get("bridgesWaiting") == 0 else None

    _, got = topotest.run_and_expect(lambda: rest() is not None, True, count=30, wait=1)
    assert got is True, "a read of the bridge does not end"
    return rest()


def test_start(r1):
    "EVPN starts with the first bridge domain: the full read brings its host."
    declare(r1, VNIS[:1])
    has_hosts(r1, VNIS[:1])


def test_one_commit(r1):
    "All other bridge domains start in one commit."
    before = reads(r1)
    declare(r1, VNIS[1:])
    has_hosts(r1, VNIS)
    after = reads(r1)
    assert after["asked"] - before["asked"] >= len(VNIS) - 1, json.dumps(after)
    assert 1 <= after["bridgeReads"] - before["bridgeReads"] <= SHARED, json.dumps(
        after
    )


def test_commits_in_a_row(r1):
    "Bridge domains go and come back, some of them while the bridge is read."
    half = VNIS[len(VNIS) // 2 :]
    gone = [("delete", "%s/vpls[name='bd%d']" % (SERVICES, i), None) for i in half]
    for _ in range(3):
        edits_ok(r1, gone)
        for part in (half[::2], half[1::2]):
            declare(r1, part)
    has_hosts(r1, VNIS)


def test_filtering_switched(r1):
    "Without VLAN filtering all rows are of no VLAN, with it again each host is back."
    before = reads(r1)
    r1.cmd_raises("ip link set br0 type bridge vlan_filtering 0")
    r1.cmd_raises("ip link set br0 type bridge vlan_filtering 1")
    has_hosts(r1, VNIS)
    after = reads(r1)
    # each switch: the reads of its own
    assert after["bridgeReads"] - before["bridgeReads"] <= 2 * SHARED, json.dumps(after)


def test_bridge_comes_late(r1):
    "The VXLAN device leaves the bridge and comes back: all its VNIs wait at a time."
    before = reads(r1)
    vids = "%d-%d" % (VID + VNIS[0], VID + VNIS[-1])
    vnis = "%d-%d" % (VNI + VNIS[0], VNI + VNIS[-1])
    r1.cmd_raises("ip link set vxlan0 nomaster")
    for cmd in (
        "ip link set vxlan0 master br0",
        "bridge link set dev vxlan0 vlan_tunnel on learning off",
        "bridge vlan add dev vxlan0 vid %s" % vids,
        "bridge vlan add dev vxlan0 vid %s tunnel_info id %s" % (vids, vnis),
    ):
        r1.cmd_raises(cmd)
    has_hosts(r1, VNIS)
    after = reads(r1)
    # the kernel tells of the VLANs in several messages, not in one for each VNI
    assert after["bridgeReads"] - before["bridgeReads"] < len(VNIS) // 4, json.dumps(
        after
    )


def test_zebra_restarts(r1):
    "zebra starts with the bridge domains and the hosts there."
    kill_router_daemons(r1.tgen, r1.name, ["zebra"])
    start_router_daemons(r1.tgen, r1.name, ["zebra"])
    has_hosts(r1, VNIS)
    after = reads(r1)
    assert after["bridgeReads"] <= SHARED, json.dumps(after)


def test_memory_leak(r1):
    "Run the memory leak test and report results."
    if not r1.tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    r1.tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
