#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The kernel renames a VRF device while it is up, and says no more of it than
the new name. A VRF is what its name declares: EVPN, the routes and the BGP
instance of the old name end at once and those of the new name start, without
a commit and without an event of another VRF. No daemon ends.

pe1 and pe2 have the underlay VRF core and an EVPN session in it. Each
declares the tenants red (L3VNI 500), blue (600) and green (700). pe2 has a VRF
device for each. pe1 has none for green: its device red has the SVIs and the
addresses for both, so it is either, by its name. br110 at pe1 is the SVI of the
bridge domain bd110 (VNI 110) of red, whose subnet is announced from red.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.staticd]

PES = ("pe1", "pe2")
L3VNI = {"red": 500, "blue": 600, "green": 700}
NET = {"red": 1, "blue": 2, "green": 3}
TABLE = {"core": 1000, "red": 1001, "blue": 1002, "green": 1003, "red2": 1004}
SUBNET = "10.4.1.0/24"
# what a rename reaches by itself, without something else that happens
SOON = 15


def run(router, *lines):
    for line in lines:
        router.cmd_raises(line)


def vrf_device(pe, name, table):
    run(
        pe,
        "ip link add %s type vrf table %d" % (name, table),
        "ip link set %s up" % name,
    )


def vni_device(pe, vni, master, address=None):
    "br<vni>, the SVI in master, with a VXLAN device of the VNI."
    number = int(pe.name[2])
    run(
        pe,
        "ip link add br%d address 00:00:5e:00:%02d:0%d type bridge stp_state 0"
        % (vni, vni // 10, number),
        "ip link set br%d master %s addrgenmode none" % (vni, master),
        "ip link add vxlan%d type vxlan id %d dstport 4789 local 10.0.0.%d dev %s-eth0"
        " nolearning" % (vni, vni, number, pe.name),
        "ip link set vxlan%d master br%d addrgenmode none" % (vni, vni),
        "ip link set vxlan%d up" % vni,
        "ip link set br%d up" % vni,
    )
    if address:
        run(pe, "ip addr add %s dev br%d" % (address, vni))


def lan(pe, vrf, *nets):
    run(
        pe,
        "ip link add lan-%s type dummy" % vrf,
        "ip link set lan-%s master %s" % (vrf, vrf),
        "ip link set lan-%s up" % vrf,
        *(
            "ip addr add 10.%d.%s.1/24 dev lan-%s" % (NET[net], pe.name[2], vrf)
            for net in nets
        )
    )


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": PES}, request.module.__name__)
    tgen.start_topology()
    for name in PES:
        pe = tgen.gears[name]
        run(
            pe,
            "sysctl -q -w net.ipv4.conf.all.rp_filter=0",
            "sysctl -q -w net.ipv4.conf.default.rp_filter=0",
            "sysctl -q -w net.ipv4.ip_forward=1",
        )
        vrf_device(pe, "core", TABLE["core"])
        run(
            pe,
            "ip link set %s-eth0 master core" % name,
            "ip link set %s-eth0 up" % name,
        )
        vrf_device(pe, "red", TABLE["red"])
        vrf_device(pe, "blue", TABLE["blue"])
        vni_device(pe, 500, "red")
        vni_device(pe, 600, "blue")
        lan(pe, "blue", "blue")
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    vni_device(pe1, 700, "red")
    vni_device(pe1, 110, "red", "10.4.1.1/24")
    lan(pe1, "red", "red", "green")
    vrf_device(pe2, "green", TABLE["green"])
    vni_device(pe2, 700, "green")
    lan(pe2, "red", "red")
    lan(pe2, "green", "green")
    for name in PES:
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    for name in PES:
        # the start of the daemons takes the addresses off a link of the topology
        run(
            tgen.gears[name],
            "ip addr add 10.0.0.%s/24 dev %s-eth0" % (name[2], name),
        )
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="pe1")
def fixture_pe1(tgen):
    """pe1 as it started: all runs, and the processes are those of the start.
    What a test renamed has its name again."""
    router = tgen.gears["pe1"]
    names = [
        link["ifname"]
        for link in json.loads(router.cmd_raises("ip -j -d link show type vrf"))
    ]
    assert sorted(names) == ["blue", "core", "red"], names
    soon(tgen, everything(tgen), "before", limit=60)
    before = pids(router)
    yield router
    assert pids(router) == before


def pids(router):
    return {name: proc.pid for name, proc in router.net.listDaemons()}


def rename(router, old, new):
    "The device is up and stays up."
    run(router, "ip link set dev %s name %s" % (old, new))


def soon(tgen, check, what, limit=SOON):
    "Every daemon runs, and check answers None before the limit is over."

    def checked():
        for name in PES:
            assert tgen.gears[name].check_router_running() == "", what
        return check()

    topotest.expect_within(checked, None, limit, what)


def show(router, command):
    return router.vtysh_cmd("show %s json" % command, isjson=True) or {}


def underlay(router, on):
    "None, or what is wrong with EVPN in core."
    dom = show(router, "evpn domain")
    has = (dom.get("state"), (dom.get("evpnVrf") or {}).get("name"))
    if has != (("on", "core") if on else ("off", None)):
        return "%s: EVPN is %s" % (router.name, has)
    return None


def l3_instance(router, tenant, live):
    "None, or what is wrong with the L3VNI of the tenant."
    state = show(router, "evpn vni %d" % L3VNI[tenant]).get("state")
    if (state == "Up") != live:
        return "%s: the L3VNI of %s is %s" % (router.name, tenant, state)
    return None


def prefix_at(router, prefix, there):
    "None, or what is wrong with the type 5 route of prefix that router has."
    address, length = prefix.split("/")
    route = "[5]:[0]:[%s]:[%s]" % (length, address)
    got = show(router, "bgp l2vpn evpn route type prefix")
    has = any(isinstance(entry, dict) and route in entry for entry in got.values())
    if has != there:
        return "%s: the prefix %s is %s" % (router.name, prefix, has)
    return None


def traffic(router, vrf, tenant, flows):
    "None, or what is wrong with a ping from vrf at pe1 to the tenant's lan at pe2."
    out = router.cmd(
        "ip vrf exec %s ping -c 1 -W 1 -I 10.%d.1.1 10.%d.2.1"
        % (vrf, NET[tenant], NET[tenant])
    )
    if (" 0% packet loss" in out) != flows:
        return "pe1: from %s to %s: %s" % (vrf, tenant, out)
    return None


def tenants(tgen, live, subnet=False, device="red"):
    """A check: of the tenants those in live have their L3VNI at pe1, their
    prefix at pe2, and those with traffic get it over the device of pe1. The
    subnet of bd110 is announced or not."""
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]

    def check():
        for tenant, net in NET.items():
            wrong = (
                l3_instance(pe1, tenant, tenant in live)
                or prefix_at(pe2, "10.%d.1.0/24" % net, tenant in live)
                or (
                    traffic(pe1, "blue" if tenant == "blue" else device, tenant, True)
                    if tenant in live
                    else None
                )
            )
            if wrong:
                return wrong
        return prefix_at(pe2, SUBNET, subnet)

    return check


def everything(tgen):
    pe1 = tgen.gears["pe1"]
    check = tenants(tgen, ("red", "blue"), subnet=True)
    return lambda: underlay(pe1, True) or check()


def test_tenant_renamed(tgen, pe1):
    "No vrf entry has the new name: red ends, and starts with its name again."
    rename(pe1, "red", "pink")
    try:
        soon(tgen, tenants(tgen, ("blue",)), "red is pink")
    finally:
        rename(pe1, "pink", "red")
    soon(tgen, everything(tgen), "pink is red")


def test_tenant_renamed_into_a_declared_name(tgen, pe1):
    "red ends, and green starts with its own L3VNI and its own instance."
    rename(pe1, "red", "green")
    try:
        soon(tgen, tenants(tgen, ("blue", "green"), device="green"), "red is green")
    finally:
        rename(pe1, "green", "red")
    soon(tgen, everything(tgen), "green is red")


def test_two_names_swapped(tgen, pe1):
    """The SVI of each L3VNI is in the other's VRF then, so neither runs, and
    each does when it has its SVI."""

    def swap():
        rename(pe1, "red", "third")
        rename(pe1, "blue", "red")
        rename(pe1, "third", "blue")

    swap()
    try:
        soon(tgen, tenants(tgen, ()), "swapped")
        run(pe1, "ip link set br500 master red", "ip link set br600 master blue")
        soon(
            tgen,
            lambda: l3_instance(pe1, "red", True) or l3_instance(pe1, "blue", True),
            "each has its SVI",
        )
    finally:
        run(pe1, "ip link set br500 master blue", "ip link set br600 master red")
        swap()
    soon(tgen, everything(tgen), "swapped again")


def test_new_device_of_the_old_name(tgen, pe1):
    "Another device is red, the first one's name is nobody's: no daemon ends."
    rename(pe1, "red", "pink")
    vrf_device(pe1, "red", TABLE["red2"])
    try:
        # without an SVI: the instance has no L3VNI that runs
        soon(tgen, lambda: l3_instance(pe1, "red", False), "a new red")
        soon(
            tgen,
            lambda: (
                None
                if "red" in show(pe1, "bgp vrfs").get("vrfs", {})
                else "pe1: bgpd has no red"
            ),
            "bgpd has red",
        )
    finally:
        run(pe1, "ip link del red")
        rename(pe1, "pink", "red")
    soon(tgen, everything(tgen), "the first device is red")


def test_underlay_renamed(tgen, pe1):
    "All of EVPN ends with the name of the underlay, and starts with it."
    rename(pe1, "core", "pink")
    try:
        soon(
            tgen,
            lambda: underlay(pe1, False) or tenants(tgen, ())(),
            "core is pink",
        )
    finally:
        rename(pe1, "pink", "core")
    soon(tgen, everything(tgen), "pink is core")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
