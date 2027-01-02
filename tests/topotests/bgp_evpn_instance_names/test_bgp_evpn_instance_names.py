#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
test_bgp_evpn_instance_names.py: commits give a VNI to another instance, or end
an instance and make it again, and restarts come in between. When all is quiet
zebra, bgpd and the kernel hold of an instance what the other side means for it.

    r1 (under test) --- 192.0.2.0/24 --- r2

r1 has the bridge domains bd100 (br100, 10.1.0.0/24) and bd200 (br200,
10.2.0.0/24) with advertise-subnet-prefix-route, the L3VNI 4001 or 4002 of RED
and 4003 of BLUE. bd100 is of RED or BLUE. r2 has bd100 with one host at a time and is the
observer of r1's IP prefix routes.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok, edits_ok, vrf_edits
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

RESTART = "/frr-bgp:bgp/all-instances/graceful-restart"
NET100 = "10.1.0.0"
NET200 = "10.2.0.0"
ROUNDS = 20


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        switch.add_link(tgen.add_router(name))


def add_vni(router, number, vni, vrf, address=None):
    "The bridge br<vni> in vrf with address and the VXLAN device vxlan<vni>."
    lines = [
        "ip link add br%u type bridge stp_state 0" % vni,
        "ip link set br%u master %s" % (vni, vrf),
        "ip link add vxlan%u type vxlan id %u dstport 4789 local 10.0.0.%u nolearning"
        % (vni, vni, number),
        "ip link set vxlan%u master br%u" % (vni, vni),
        "ip link set br%u up" % vni,
        "ip link set vxlan%u up" % vni,
    ]
    if address:
        lines.append("ip addr add %s dev br%u" % (address, vni))
    for line in lines:
        router.cmd_raises(line)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for number, router in enumerate(tgen.routers().values(), 1):
        for vrf, table in (("RED", 10), ("BLUE", 20)):
            router.cmd_raises("ip link add %s type vrf table %u" % (vrf, table))
            router.cmd_raises("ip link set %s up" % vrf)
        add_vni(router, number, 100, "RED", "10.1.0.%u/24" % number)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    add_vni(r1, 1, 200, "RED", "10.2.0.1/24")
    add_vni(r1, 1, 4001, "RED")
    add_vni(r1, 1, 4002, "RED")
    add_vni(r1, 1, 4003, "BLUE")
    # br200 has carrier without its VXLAN device
    r1.cmd_raises("ip link add hosts200 type dummy")
    r1.cmd_raises("ip link set hosts200 master br200")
    r1.cmd_raises("ip link set hosts200 up")
    # the VTEPs reach each other
    r1.cmd_raises("ip route add 10.0.0.2/32 dev r1-eth0")
    r2.cmd_raises("ip route add 10.0.0.1/32 dev r2-eth0")
    r2.cmd_raises("ip link add hosts0 type dummy")
    r2.cmd_raises("ip link set hosts0 master br100")
    r2.cmd_raises("ip link set hosts0 up")
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def bridge_domain(name, vni, vrf, domain):
    evpn = {"vni": vni, "advertise-subnet-prefix-route": "enable"}
    return {"name": name, "vrf": vrf, "domain": [{"name": domain, "evpn": evpn}]}


def commit(r1, domain="dc", l3vni=4001, bd100="RED", bd200=True):
    """One commit of r1's tenants and services: the L3VNI of RED, the tenant of
    bd100 (None for no bd100), whether bd200 is there."""
    vpls = []
    if bd100:
        vpls.append(bridge_domain("bd100", 100, bd100, domain))
    if bd200:
        vpls.append(bridge_domain("bd200", 200, "RED", domain))

    def tenant(name, vni):
        ipvrf = {"domain": [{"name": domain, "evpn": {"l3vni": vni}}]}
        return {"name": name, "type": "tenant", "frr-services:l3vpn": ipvrf}

    services = {
        "domain": [
            {
                "name": domain,
                "transport": {"vxlan": {}},
                "underlay-vrf": "default",
            }
        ],
        "vpls": vpls,
    }
    edits_ok(
        r1,
        vrf_edits(
            "replace",
            {
                "frr-vrf:vrf": [tenant("RED", l3vni), tenant("BLUE", 4003)],
                "frr-services:services": services,
            },
        ),
    )


def host(number):
    return "00:00:5e:00:53:%02x" % number


def host_comes(r2, number):
    r2.cmd_raises("bridge fdb add %s dev hosts0 master static" % host(number))


def host_leaves(r2, number):
    r2.cmd_raises("bridge fdb del %s dev hosts0 master" % host(number))


def remote_macs(r1):
    "The remote MACs of VNI 100 by zebra and by the kernel, both sorted."
    zebra = r1.vtysh_json("show evpn mac vni 100 json").get("macs", {})
    kernel = json.loads(r1.cmd_raises("bridge -j fdb show dev vxlan100"))
    return {
        "zebra": sorted(mac for mac, e in zebra.items() if e["type"] == "remote"),
        "kernel": sorted(
            e["mac"]
            for e in kernel
            if "dst" in e and e["mac"].startswith("00:00:5e:00:53")
        ),
    }


def macs(*numbers):
    want = sorted(host(number) for number in numbers)
    return {"zebra": want, "kernel": want}


def subnet_rds(r2, net):
    "The RDs of r1's IP prefix routes of net at r2."
    routes = r2.vtysh_json("show bgp l2vpn evpn route type prefix json")
    return sorted(
        rd
        for rd, entry in routes.items()
        if isinstance(entry, dict) and any("[%s]" % net in prefix for prefix in entry)
    )


def rds(*l3vnis):
    return sorted("10.0.0.1:%u" % l3vni for l3vni in l3vnis)


def comes(check, expected, what):
    "check() returns expected within a minute."
    _, result = topotest.run_and_expect(check, expected, count=60, wait=1)
    assert result == expected, "%s: %s" % (what, result)


def stays(check, expected, what):
    "check() returns expected now and for fifteen seconds."
    changed, result = topotest.run_and_expect(
        lambda: check() == expected, False, count=15, wait=1
    )
    assert not changed and result is True, "%s: %s" % (what, check())


def quiet(r1, r2, hosts, subnets100, subnets200, what):
    "The remote hosts of bd100 at r1 and the subnets at r2, and they stay so."
    comes(functools.partial(remote_macs, r1), macs(*hosts), what + ", hosts")
    comes(functools.partial(subnet_rds, r2, NET100), subnets100, what + ", bd100")
    comes(functools.partial(subnet_rds, r2, NET200), subnets200, what + ", bd200")
    stays(
        lambda: (remote_macs(r1), subnet_rds(r2, NET100), subnet_rds(r2, NET200)),
        (macs(*hosts), subnets100, subnets200),
        what + ", later",
    )


def test_all_there():
    r1, r2 = get_topogen().gears["r1"], get_topogen().gears["r2"]
    commit(r1)
    host_comes(r2, 1)
    quiet(r1, r2, [1], rds(4001), rds(4001), "at first")


def test_l3vni_replaced_with_the_last_bridge_domain_of_a_subnet():
    "bd200 goes in the commit that replaces the L3VNI: its subnet is not announced again."
    r1, r2 = get_topogen().gears["r1"], get_topogen().gears["r2"]
    commit(r1, l3vni=4002, bd200=False)
    quiet(r1, r2, [1], rds(4002), [], "without bd200")
    commit(r1)
    quiet(r1, r2, [1], rds(4001), rds(4001), "bd200 back")


def test_l3vni_replaced():
    "The bridge domains stay: both subnets are announced under the other L3VNI."
    r1, r2 = get_topogen().gears["r1"], get_topogen().gears["r2"]
    commit(r1, l3vni=4002)
    quiet(r1, r2, [1], rds(4002), rds(4002), "L3VNI 4002")
    commit(r1)
    quiet(r1, r2, [1], rds(4001), rds(4001), "L3VNI 4001")


def test_domain_renamed():
    "Every instance is another one, and has all it had."
    r1, r2 = get_topogen().gears["r1"], get_topogen().gears["r2"]
    commit(r1, domain="dc2")
    quiet(r1, r2, [1], rds(4001), rds(4001), "domain dc2")
    commit(r1)
    quiet(r1, r2, [1], rds(4001), rds(4001), "domain dc")


def test_declared_while_its_device_is_down():
    "The subnet of a bridge domain is its SVI's: it does not wait for the VXLAN device."
    r1, r2 = get_topogen().gears["r1"], get_topogen().gears["r2"]
    commit(r1, bd200=False)
    comes(functools.partial(subnet_rds, r2, NET200), [], "bd200 gone")
    r1.cmd_raises("ip link set vxlan200 down")
    commit(r1)
    comes(functools.partial(subnet_rds, r2, NET200), rds(4001), "the device is down")
    r1.cmd_raises("ip link set vxlan200 up")
    quiet(r1, r2, [1], rds(4001), rds(4001), "the device is up")


def l3vni_state(r1, vni):
    return r1.vtysh_json("show evpn vni %u json" % vni).get("state")


def test_linux_vrf_of_the_tenant_deleted_and_made_again():
    """No commit: the Linux VRF of RED goes and comes back. A subnet is announced while
    its SVI is in it, not by the L3VNI's return alone. Without a RED the remote hosts
    stay: no VRF is the right one. With an SVI outside of RED they go after a while."""
    r1, r2 = get_topogen().gears["r1"], get_topogen().gears["r2"]
    quiet(r1, r2, [1], rds(4001), rds(4001), "before")
    r1.cmd_raises("ip link del RED")
    quiet(r1, r2, [1], [], [], "without RED")
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    r1.cmd_raises("ip link set br4001 master RED")
    comes(functools.partial(l3vni_state, r1, 4001), "Up", "the L3VNI in the new RED")
    quiet(r1, r2, [], [], [], "the SVIs are not in the new RED")
    for vni in (4002, 100, 200):
        r1.cmd_raises("ip link set br%u master RED" % vni)
    quiet(r1, r2, [1], rds(4001), rds(4001), "the SVIs are in the new RED")


def commits_and_hosts(r1, r2, first, change):
    """ROUNDS pairs of commits, change(True) and change(False), back to back. A
    host of r2 leaves for good in each pair and the next one comes. first is the
    host there before, returns the one there after."""
    for number in range(first, first + ROUNDS):
        change(True)
        host_leaves(r2, number)
        change(False)
        host_comes(r2, number + 1)
    return first + ROUNDS


def move_bd100(r1, away):
    "bd100 and its SVI are of BLUE, or of RED again."
    vrf = "BLUE" if away else "RED"
    r1.cmd_raises("ip link set br100 master %s" % vrf)
    commit(r1, bd100=vrf)


def test_commits_in_a_row():
    "The tenant of bd100 changes, bd100 goes and comes: no host that left is there."
    r1, r2 = get_topogen().gears["r1"], get_topogen().gears["r2"]
    last = commits_and_hosts(r1, r2, 1, functools.partial(move_bd100, r1))
    quiet(r1, r2, [last], rds(4001), rds(4001), "tenants")
    last = commits_and_hosts(
        r1, r2, last, lambda away: commit(r1, bd100=None if away else "RED")
    )
    quiet(r1, r2, [last], rds(4001), rds(4001), "bd100 made again")
    host_leaves(r2, last)
    host_comes(r2, 1)
    quiet(r1, r2, [1], rds(4001), rds(4001), "the first host again")


@pytest.mark.parametrize(
    "daemon,mode",
    [("bgpd", "disable"), ("bgpd", "restarter"), ("zebra", "disable")],
)
def test_restart_between_commits(daemon, mode):
    """The daemon is down while bd100 changes its tenant, and up for the change
    back. The host of bgpd's restart changes meanwhile, zebra's stays: a zebra that
    was killed leaves its rows in the kernel, and the next one takes over those it
    is told again."""
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    graceful = {"mode": mode, "rib-stale-time": 20}
    edit_ok(r1, "merge", RESTART, {"frr-bgp:graceful-restart": graceful})
    quiet(r1, r2, [1], rds(4001), rds(4001), "before")

    kill_router_daemons(tgen, "r1", [daemon], save_config=False)
    move_bd100(r1, True)
    there = 1
    if daemon == "bgpd":
        host_leaves(r2, 1)
        host_comes(r2, 2)
        there = 2
    start_router_daemons(tgen, "r1", [daemon])
    move_bd100(r1, False)
    quiet(r1, r2, [there], rds(4001), rds(4001), "after")
    host_leaves(r2, there)
    quiet(r1, r2, [], rds(4001), rds(4001), "no host")
    host_comes(r2, 1)
    quiet(r1, r2, [1], rds(4001), rds(4001), "the first host again")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
