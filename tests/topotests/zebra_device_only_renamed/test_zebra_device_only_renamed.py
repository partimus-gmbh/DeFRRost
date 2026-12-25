#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A device is renamed while it is up, and the kernel says nothing else of it:
it keeps its index, its addresses, its routes, its master and what is built on
it, and tells zebra the new name alone. zebra has to have all of it under the
new name, and nothing under the old one.

r1 runs zebra and staticd. The devices are made by the tests, one kind at a
time: "port1" is renamed "port1old". After each step zebra is compared with
the kernel, device by device. Each test takes its devices away again.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons
from lib.mgmt_edit import config
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

# what makes the nth device of a kind with the name %(dev)s
KINDS = {
    "bond": [
        "ip link add %(dev)s type bond mode active-backup",
        "ip link add member%(n)d type dummy",
        "ip link set member%(n)d master %(dev)s",
        "ip link set member%(n)d up",
    ],
    # a port of its own, its other end is up
    "veth": [
        "ip link add %(dev)s type veth peer name member%(n)d",
        "ip link set member%(n)d up",
    ],
    "vlan": ["ip link add link trunk name %(dev)s type vlan id 10%(n)d"],
    "vxlan": [
        "ip link add %(dev)s type vxlan id 10%(n)d dstport 4789 local 10.0.0.1 nolearning"
    ],
    "bridge": [
        "ip link add %(dev)s type bridge",
        "ip link add member%(n)d type dummy",
        "ip link set member%(n)d master %(dev)s",
        "ip link set member%(n)d up",
    ],
    "bridge-port": [
        "ip link add %(dev)s type dummy",
        "ip link set %(dev)s master br0",
    ],
    "bond-member": [
        "ip link add %(dev)s type dummy",
        "ip link set %(dev)s master bond0",
    ],
}
MADE = ("up1", "port1old", "port1", "port1new", "member1", "member2")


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
        "ip link add bond0 type bond mode active-backup",
    ):
        r1.cmd_raises(line)
    for dev in ("RED", "trunk", "br0", "bond0"):
        r1.cmd_raises("ip link set %s up" % dev)
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def r1(tgen):
    "r1 without the devices of a test, before it and after it."
    router = tgen.gears["r1"]
    assert router.check_router_running() == ""
    yield router
    for dev in MADE:
        router.run("ip link del %s" % dev)


def kernel_devices(router):
    "What the kernel has: {name: what zebra has to show of it}."
    links = json.loads(router.cmd_raises("ip -j -d addr show"))
    kinds = {
        link["ifname"]: link.get("linkinfo", {}).get("info_kind") for link in links
    }
    wanted = {}
    for link in links:
        master = link.get("master")
        wanted[link["ifname"]] = {
            "index": link["ifindex"],
            "up": "UP" in link["flags"],
            "vrfName": (
                link["ifname"]
                if kinds[link["ifname"]] == "vrf"
                else master
                if kinds.get(master) == "vrf"
                else "default"
            ),
            "masterInterface": (
                master if kinds.get(master) in ("bond", "bridge") else None
            ),
            "parentInterface": link.get("link"),
            "addresses": sorted(
                "%s/%d" % (addr["local"], addr["prefixlen"])
                for addr in link["addr_info"]
                if not addr.get("tentative")
                # the kernel's own two of lo, which zebra leaves out
                and addr["local"] not in ("127.0.0.1", "::1")
            ),
        }
    return wanted


def zebra_devices(router):
    "What zebra has with an index, in the form of kernel_devices()."
    return {
        name: {
            "index": got["index"],
            "up": got["administrativeStatus"] == "up",
            "vrfName": got["vrfName"],
            "masterInterface": got.get("masterInterface", got.get("masterIfindex")),
            "parentInterface": got.get("parentInterface", got.get("parentIfindex")),
            "addresses": sorted(a["address"] for a in got.get("ipAddresses", [])),
        }
        for name, got in router.vtysh_cmd(
            "show interface vrf all json", isjson=True
        ).items()
        if "index" in got
    }


def expect(tgen, check, what):
    "Every daemon runs, and check gets to answer None."

    def checked():
        # a case that fails says nothing of the next one, a dead daemon does
        assert tgen.gears["r1"].check_router_running() == "", what
        return check()

    _, result = topotest.run_and_expect(checked, None, count=20, wait=1)
    assert result is None, "%s: %s" % (what, result)


def expect_as_kernel(tgen, router, what):
    "zebra has the devices of the kernel, each as it is there, and no other."

    def check():
        kernel, zebra = kernel_devices(router), zebra_devices(router)
        wrong = {
            name: {"kernel": kernel.get(name), "zebra": zebra.get(name)}
            for name in set(kernel) | set(zebra)
            if kernel.get(name) != zebra.get(name)
        }
        return wrong or None

    expect(tgen, check, what)


def make(router, kind, n=1, name="port1"):
    "The nth device of the kind has the name and is up, with an address of each family."
    for line in KINDS[kind]:
        router.cmd_raises(line % {"dev": name, "n": n})
    router.cmd_raises("ip link set dev %s up" % name)
    router.cmd_raises("ip addr add 192.0.2.%d/24 dev %s" % (n, name))
    router.cmd_raises("ip addr add 192.0.2.%d/24 dev %s" % (n + 20, name))
    router.cmd_raises("ip addr add 2001:db8::%d/64 dev %s nodad" % (n, name))


def rename(router, old, new):
    router.cmd_raises("ip link set dev %s name %s" % (old, new))


def route_check(router, prefix, dev, protocol):
    "A check: zebra has the route of the protocol selected over dev, or none (None)."

    def check():
        family = "ipv6" if ":" in prefix else "ip"
        out = router.vtysh_cmd("show %s route %s json" % (family, prefix), isjson=True)
        over = [
            hop.get("interfaceName")
            for route in out.get(prefix, [])
            if route["protocol"] == protocol and route.get("selected")
            for hop in route["nexthops"]
            if hop.get("active") and hop.get("interfaceName")
        ]
        wanted = [dev] if dev else []
        return None if over == wanted else "%s over %s: %s" % (prefix, dev, out)

    return check


def kernel_route_check(router, prefix, dev):
    "A check: the kernel has the route over dev, or none (None)."

    def check():
        family = "-6" if ":" in prefix else "-4"
        out = json.loads(router.cmd_raises("ip -j %s route show %s" % (family, prefix)))
        # a group of nexthops is a list, also one of a single nexthop
        over = [hop["dev"] for r in out for hop in r.get("nexthops", [r])]
        return None if over == ([dev] if dev else []) else out

    return check


@pytest.mark.parametrize("kind", KINDS)
def test_only_renamed(tgen, r1, kind):
    "Nothing comes after the rename, and nothing after the rename back."
    make(r1, kind)
    expect_as_kernel(tgen, r1, "made")
    rename(r1, "port1", "port1old")
    expect_as_kernel(tgen, r1, "renamed")
    rename(r1, "port1old", "port1")
    expect_as_kernel(tgen, r1, "renamed back")


@pytest.mark.parametrize("kind", KINDS)
def test_renamed_and_deleted(tgen, r1, kind):
    "The device goes under its new name: nothing is left of either."
    make(r1, kind)
    expect_as_kernel(tgen, r1, "made")
    rename(r1, "port1", "port1old")
    r1.cmd_raises("ip link del dev port1old")
    expect_as_kernel(tgen, r1, "deleted")


@pytest.mark.parametrize("kind", KINDS)
def test_two_swap_their_names(tgen, r1, kind):
    "port1 and port1old, both up, take each other's name over a third one."
    make(r1, kind, 1, "port1")
    make(r1, kind, 2, "port1old")
    expect_as_kernel(tgen, r1, "made")
    rename(r1, "port1", "port1new")
    rename(r1, "port1old", "port1")
    rename(r1, "port1new", "port1old")
    expect_as_kernel(tgen, r1, "swapped")


@pytest.mark.parametrize("kind", ["bond", "bridge", "vxlan", "bridge-port"])
def test_renamed_with_a_device_on_it(tgen, r1, kind):
    "A VLAN device over it stays on it."
    make(r1, kind)
    r1.cmd_raises("ip link add link port1 name up1 type vlan id 7")
    r1.cmd_raises("ip link set dev up1 up")
    expect_as_kernel(tgen, r1, "made")
    rename(r1, "port1", "port1old")
    expect_as_kernel(tgen, r1, "renamed")


def test_renamed_in_a_vrf(tgen, r1):
    "A bond with a member, in a VRF."
    make(r1, "bond")
    r1.cmd_raises("ip link set dev port1 master RED")
    expect_as_kernel(tgen, r1, "made")
    rename(r1, "port1", "port1old")
    expect_as_kernel(tgen, r1, "renamed")


def test_routes_over_it(tgen, r1):
    "Static routes follow the names they are given, all others the device."
    make(r1, "bridge-port")
    r1.cmd_raises("ip route add 203.0.113.0/24 via 192.0.2.8 dev port1 proto 77")
    r1.cmd_raises("ip route add 2001:db8:77::/48 dev port1 proto 77")

    def routes(dev, other, named, unnamed):
        for check, args in (
            (route_check, ("192.0.2.0/24", dev, "connected")),
            (route_check, ("2001:db8::/64", dev, "connected")),
            (route_check, ("203.0.113.0/24", dev, "kernel")),
            (route_check, ("2001:db8:77::/48", dev, "kernel")),
            (route_check, (named, dev, "static")),
            (route_check, (unnamed, other, "static")),
            (route_check, ("198.51.100.3/32", dev, "static")),
            (route_check, ("2001:db8:100::3/128", dev, "static")),
            (kernel_route_check, ("203.0.113.0/24", dev)),
            (kernel_route_check, ("2001:db8:77::/48", dev)),
            (kernel_route_check, (named, dev)),
            (kernel_route_check, (unnamed, other)),
            (kernel_route_check, ("198.51.100.3/32", dev)),
            (kernel_route_check, ("2001:db8:100::3/128", dev)),
        ):
            expect(tgen, check(r1, *args), "%s over %s" % (args[0], args[1]))

    routes("port1", None, "198.51.100.1/32", "198.51.100.2/32")
    rename(r1, "port1", "port1old")
    routes("port1old", None, "198.51.100.2/32", "198.51.100.1/32")

    # what the device loses from now on is lost under its new name
    r1.cmd_raises("ip link set dev port1old down")
    for prefix, protocol in (
        ("203.0.113.0/24", "kernel"),
        ("2001:db8:77::/48", "kernel"),
        ("198.51.100.2/32", "static"),
        ("198.51.100.3/32", "static"),
    ):
        expect(tgen, route_check(r1, prefix, None, protocol), "down")
    expect_as_kernel(tgen, r1, "down")


def test_settings_stay_with_the_name(tgen, r1):
    "An address and a description of port1: the next device of the name has them."
    config(
        r1,
        "configure terminal\ninterface port1\ndescription first\n"
        "ip address 192.0.2.77/24\n",
    )
    make(r1, "bridge-port")

    def configured(name, there):
        def check():
            out = r1.vtysh_cmd("show interface vrf all json", isjson=True).get(name, {})
            text = out.get("description")
            return None if (text == "first") == there else "%s: %s" % (name, out)

        return check

    def address(name):
        def check():
            got = kernel_devices(r1)[name]["addresses"]
            return None if "192.0.2.77/24" in got else "%s: %s" % (name, got)

        return check

    try:
        expect(tgen, address("port1"), "made")
        expect_as_kernel(tgen, r1, "made")
        rename(r1, "port1", "port1old")
        expect_as_kernel(tgen, r1, "renamed")
        expect(tgen, configured("port1", True), "renamed")
        expect(tgen, configured("port1old", False), "renamed")
        make(r1, "bridge-port", 2)
        expect(tgen, address("port1"), "the next one")
        expect_as_kernel(tgen, r1, "the next one")
    finally:
        config(
            r1,
            "configure terminal\ninterface port1\nno description\n"
            "no ip address 192.0.2.77/24\n",
        )


@pytest.fixture(scope="module")
def without_staticd(tgen):
    """
    staticd ends by its own rule when a VRF comes whose name it has with another
    number: it is not there from here on.
    """
    kill_router_daemons(tgen, "r1", ["staticd"], save_config=False)


def make_vrf(router, n, name):
    "The nth VRF device has the name and a port with an address."
    for line in (
        "ip link add %(dev)s type vrf table 4%(n)d",
        "ip link set dev %(dev)s up",
        "ip link add member%(n)d type dummy",
        "ip link set dev member%(n)d master %(dev)s",
        "ip link set dev member%(n)d up",
        "ip addr add 192.0.2.%(n)d/24 dev member%(n)d",
    ):
        router.cmd_raises(line % {"dev": name, "n": n})


def test_vrf_device_renamed(tgen, without_staticd, r1):
    "A VRF device with a port in it, and back again."
    make_vrf(r1, 1, "port1")
    expect_as_kernel(tgen, r1, "made")
    rename(r1, "port1", "port1old")
    expect_as_kernel(tgen, r1, "renamed")
    rename(r1, "port1old", "port1")
    expect_as_kernel(tgen, r1, "renamed back")


def test_vrf_device_renamed_and_a_new_one(tgen, without_staticd, r1):
    "A new VRF device has the old name, with its own port."
    make_vrf(r1, 1, "port1")
    expect_as_kernel(tgen, r1, "made")
    rename(r1, "port1", "port1old")
    make_vrf(r1, 2, "port1")
    expect_as_kernel(tgen, r1, "a new one")


def test_vrf_device_renamed_and_deleted(tgen, without_staticd, r1):
    "The VRF goes under its new name: its port is in no VRF."
    make_vrf(r1, 1, "port1")
    expect_as_kernel(tgen, r1, "made")
    rename(r1, "port1", "port1old")
    r1.cmd_raises("ip link del dev port1old")
    expect_as_kernel(tgen, r1, "deleted")


def test_two_vrf_devices_swap_their_names(tgen, without_staticd, r1):
    "Each keeps its port over the names."
    make_vrf(r1, 1, "port1")
    make_vrf(r1, 2, "port1old")
    expect_as_kernel(tgen, r1, "made")
    rename(r1, "port1", "port1new")
    rename(r1, "port1old", "port1")
    rename(r1, "port1new", "port1old")
    expect_as_kernel(tgen, r1, "swapped")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
