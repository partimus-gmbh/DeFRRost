#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A host takes the address of a gateway that another node announces as
immutable (the I flag of the ARP/ND extended community, RFC 9047).

    pe1 --- s1 --- pe2 --- h2

pe1 and pe2 are VTEPs of bd100 (VNI 100). pe1 has the gateway's addresses
10.20.0.1 and 2001:db8:20::1 as the unique set of its IRB, which it announces
or not. Its routes carry I. They carry the static flag of MAC mobility too:
an export route-map takes that one away, so that I alone speaks for the
binding. h2 has the same two addresses. pe2 has no IRB in bd100, only an
address of its own that h2 pings, so that the kernel learns h2.

The routes of both have the sequence number 0, and pe2's VTEP is the lower
one: without I the host wins. With I the address goes to pe1's MAC, unless
pe2's receive-immutable-flag is ignore. h2's MAC stays where it is.
"""

import functools
import json
import os

import pytest

from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
BD = "/frr-services:services/vpls[name='bd100']"
ROUTES = BD + "/irb/unique/advertise/routes"
EVPN = BD + "/domain[name='dc']/evpn"
FLAG = EVPN + "/arp-nd-community/receive-immutable-flag"
SESSION = (
    "/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address='192.168.1.2']"
    "/address-family/l2vpn-evpn"
)
VTEP = {"pe1": "10.0.0.9", "pe2": "10.0.0.2"}
GATEWAY_MAC = "00:00:5e:00:53:01"
HOST_MAC = "00:00:5e:00:53:02"
ADDRESSES = ("10.20.0.1", "2001:db8:20::1")
OWN = {"10.20.0.1": "10.20.0.2", "2001:db8:20::1": "2001:db8:20::2"}


def build_topo(tgen):
    "Two VTEPs and a host behind the second."
    switch = tgen.add_switch("s1")
    for name in ("pe1", "pe2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h2", "10.20.0.1/24", "via 10.20.0.2")
    tgen.add_link(tgen.gears["pe2"], tgen.gears["h2"], "pe2-eth1", "h2-eth0")


def config_dataplane(router, number):
    "The tenant's VRF, and bd100 as a bridge with its VXLAN device."
    for command in (
        "ip link add t10 type vrf table 10",
        "ip link set t10 up",
        "ip link add br100 type bridge stp_state 0 mcast_snooping 0",
        "ip link set br100 address 00:00:5e:00:53:%s" % ("01" if number == 1 else "12"),
        "ip link set br100 master t10",
        "ip addr add 10.20.0.%d/24 dev br100" % number,
        "ip addr add 2001:db8:20::%d/64 dev br100 nodad" % number,
        "ip link add vxlan100 type vxlan id 100 dstport 4789 local %s nolearning"
        % VTEP[router.name],
        "ip link set vxlan100 master br100 addrgenmode none",
        "ip link set vxlan100 up",
        "ip link set br100 up",
    ):
        router.cmd_raises(command)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for number, name in enumerate(("pe1", "pe2"), 1):
        config_dataplane(tgen.gears[name], number)
    pe2, h2 = tgen.gears["pe2"], tgen.gears["h2"]
    pe2.cmd_raises("ip link set pe2-eth1 master br100 addrgenmode none")
    h2.cmd_raises("ip link set h2-eth0 address %s" % HOST_MAC)
    h2.cmd_raises("ip addr add 2001:db8:20::1/64 dev h2-eth0 nodad")
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    for gear in tgen.gears.values():
        topotest.neigh_gc_stale_time(gear)
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def set_flag(pe2, value):
    "receive-immutable-flag of bd100."
    data = {"arp-nd-community": {"receive-immutable-flag": value}}
    edit_ok(pe2, "merge", EVPN, {"frr-services:evpn": data})


def announce(pe1, on):
    "Whether pe1 announces its gateway's addresses."
    routes = {"unique": {"advertise": {"routes": "none"}}}
    if on:
        edit_ok(pe1, "remove", ROUTES)
    else:
        edit_ok(pe1, "merge", BD + "/irb", {"frr-services:irb": routes})


def expect(fn, *args):
    "Run fn until it answers None."
    _, result = topotest.run_and_expect(functools.partial(fn, *args), None, 60, 1)
    assert result is None, result


def host_speaks(tgen):
    "The kernel of pe2 hears h2 with both addresses."
    h2 = tgen.gears["h2"]
    # without a neighbor h2 asks for pe2 first, and that names h2's MAC
    h2.run("ip neigh flush dev h2-eth0")
    for address, own in OWN.items():
        h2.run("ping -c 1 -W 1 -I %s %s" % (address, own))


def paths(router, mac, address):
    "The paths of the MAC/IP route of mac and address, of every node."
    table = json.loads(router.vtysh_cmd("show bgp l2vpn evpn route type 2 json"))
    found = []
    for rd in table.values():
        if not isinstance(rd, dict):
            continue
        for prefix, entry in rd.items():
            if not isinstance(entry, dict):
                continue
            if mac in prefix and prefix.endswith("[%s]" % address):
                for path in entry.get("paths", []):
                    found += path if isinstance(path, list) else [path]
    return found


def communities(path):
    return path.get("extendedCommunity", {}).get("string", "")


def check_received(pe2, static):
    "pe2 has pe1's two bindings with I, and with the static flag as told."
    for address in ADDRESSES:
        got = [communities(p) for p in paths(pe2, GATEWAY_MAC, address)]
        if len(got) != 1 or "Immutable" not in got[0]:
            return "%s: %s" % (address, got)
        if ("sticky" in got[0]) != static:
            return "%s, static %s: %s" % (address, static, got)
    return None


def check_not_received(pe2):
    for address in ADDRESSES:
        got = paths(pe2, GATEWAY_MAC, address)
        if got:
            return "%s: %s" % (address, got)
    return None


def check_owner(pe2, kind, mac):
    "zebra and the kernel of pe2 have both addresses on mac."
    for address in ADDRESSES:
        text = pe2.vtysh_cmd("show evpn arp-cache vni 100 ip %s json" % address)
        entry = json.loads(text or "{}")
        got = (entry.get("type"), entry.get("mac"))
        if got != (kind, mac):
            return "zebra has %s as %s" % (address, got)
        rows = json.loads(
            pe2.cmd_raises(
                "ip -j -%d neigh show %s dev br100"
                % (6 if ":" in address else 4, address)
            )
            or "[]"
        )
        if [r.get("lladdr") for r in rows] != [mac]:
            return "the kernel has %s as %s" % (address, rows)
    return None


def check_announced(pe1, there):
    "pe1 has pe2's routes of the host with both addresses, or neither."
    for address in ADDRESSES:
        got = paths(pe1, HOST_MAC, address)
        if bool(got) != there:
            return "%s: %s" % (address, got)
    return None


def check_host_mac(pe2):
    "h2's MAC is a local one of pe2."
    text = pe2.vtysh_cmd("show evpn mac vni 100 mac %s json" % HOST_MAC)
    entry = json.loads(text or "{}").get(HOST_MAC, {})
    return None if entry.get("type") == "local" else "the MAC is %s" % entry


def host_has_it(tgen):
    "The host is there, and pe2 announces it."
    host_speaks(tgen)
    return check_owner(tgen.gears["pe2"], "local", HOST_MAC) or check_announced(
        tgen.gears["pe1"], True
    )


def test_host_has_the_addresses(tgen):
    "pe1 announces no address: the host has both."
    expect(host_has_it, tgen)
    assert check_not_received(tgen.gears["pe2"]) is None


def test_immutable_binding_takes_them(tgen):
    "pe1 announces its bindings with I: the addresses go to pe1's MAC."
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    announce(pe1, True)
    expect(check_received, pe2, False)
    expect(check_owner, pe2, "remote", GATEWAY_MAC)
    expect(check_announced, pe1, False)


def test_host_does_not_get_them_back(tgen):
    "The host speaks again: it has its MAC there, the addresses not."
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    for _ in range(3):
        host_speaks(tgen)
    expect(check_host_mac, pe2)
    expect(check_owner, pe2, "remote", GATEWAY_MAC)
    expect(check_announced, pe1, False)


def test_ignore_leaves_them_to_the_host(tgen):
    """Under ignore I is not read: a binding of pe1 is that of any other host, and
    the host takes the addresses when it speaks, with a higher number. They stay
    with it when pe1 withdraws and announces again."""
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    for _ in range(3):
        host_speaks(tgen)
        assert check_owner(pe2, "remote", GATEWAY_MAC) is None
    set_flag(pe2, "ignore")
    expect(host_has_it, tgen)
    announce(pe1, False)
    expect(check_not_received, pe2)
    assert host_has_it(tgen) is None
    announce(pe1, True)
    expect(check_received, pe2, False)
    assert host_has_it(tgen) is None


def test_honor_takes_them_in_place(tgen):
    "The setting changes while both routes are there."
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    set_flag(pe2, "honor")
    expect(check_owner, pe2, "remote", GATEWAY_MAC)
    expect(check_announced, pe1, False)
    edit_ok(pe2, "remove", FLAG)
    assert check_owner(pe2, "remote", GATEWAY_MAC) is None


def test_binding_goes(tgen):
    "pe1 withdraws its bindings: the host has the addresses when it speaks."
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    announce(pe1, False)
    expect(check_not_received, pe2)
    expect(host_has_it, tgen)


def test_static_flag_takes_them(tgen):
    "With the static flag of MAC mobility pe1 has them without a look at I."
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    set_flag(pe2, "ignore")
    edit_ok(pe1, "delete", SESSION + "/export-route-map")
    announce(pe1, True)
    expect(check_received, pe2, True)
    expect(check_owner, pe2, "remote", GATEWAY_MAC)
    expect(check_announced, pe1, False)
