#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A host that moves to this VTEP and gets its address behind its first frame, as
with DHCP or SLAAC, or has it already.

    h1 --s2-- r1 --s1-- leaf   (../bgp_evpn_prefix_gateway/route_speaker.py)

r1 is a VTEP of AS 65000 with the tenant vrf-blue (L3VNI 2234) and its bridge
domain bd100 (VNI 100, br100 with 10.30.0.1/24 and 2001:db8:30::1/64). The old leaf
10.100.0.11 has announced the MAC and the addresses of h1. It withdraws them when
the MAC is at r1, or says nothing any more.

h1 sends through its gateway into a blackhole of vrf-blue. Nothing makes r1 answer
it, so r1 has nothing but the one question of h1 for its gateway to learn it from.
"""

import json
import os
import platform
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SPEAKER = os.path.join(CWD, "../bgp_evpn_prefix_gateway/route_speaker.py")
OLD_LEAF = "10.100.0.11"
SUBNETS = {"ipv4": "10.30.0.%d", "ipv6": "2001:db8:30::%x"}
LENGTHS = {"ipv4": ("24", "32"), "ipv6": ("64", "128")}
GATEWAYS = {"ipv4": "10.30.0.1", "ipv6": "2001:db8:30::1"}
BLACKHOLES = {"ipv4": "192.0.2.%s", "ipv6": "2001:db8:ff::%s"}
FAMILIES = ("ipv4", "ipv6")
# a frame of the host that says no address
FRAME = (
    "import socket, sys; s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); "
    "s.bind(('h1-eth0', 0)); mac = bytes.fromhex(sys.argv[1].replace(':', '')); "
    "s.send(bytes([255] * 6) + mac + bytes([0x88, 0xB5]) + bytes(46))"
)

_speaker = []


def build_topo(tgen):
    "Build function"
    tgen.add_router("r1")
    tgen.add_host("leaf", "10.0.0.100/24", "via 10.0.0.1")
    tgen.add_host("h1", "10.30.0.250/24", "via 10.30.0.1")
    for number, name in enumerate(("leaf", "h1"), 1):
        switch = tgen.add_switch("s%d" % number)
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears[name])


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    if topotest.version_cmp(platform.release(), "4.18") < 0:
        pytest.skip("EVPN needs kernel 4.18")

    r1 = tgen.gears["r1"]
    r1.cmd_raises(
        """
ip link add vrf-blue type vrf table 10
ip link set dev vrf-blue up
ip link add br2234 address 52:54:00:00:01:ba type bridge stp_state 0
ip link set dev br2234 master vrf-blue
ip link add vxlan2234 type vxlan id 2234 dstport 4789 local 10.100.0.1 nolearning
ip link set dev vxlan2234 master br2234
ip link set dev br2234 up
ip link set dev vxlan2234 up
ip link add br100 address 52:54:00:00:01:64 type bridge stp_state 0
ip link set dev br100 master vrf-blue
ip link add vxlan100 type vxlan id 100 dstport 4789 local 10.100.0.1 nolearning
ip link set dev vxlan100 master br100
ip link set dev r1-eth1 master br100
ip link set dev br100 up
ip link set dev vxlan100 up
ip addr add 10.30.0.1/24 dev br100
ip -6 addr add 2001:db8:30::1/64 dev br100 nodad
ip route add blackhole 192.0.2.0/24 vrf vrf-blue
ip -6 route add blackhole 2001:db8:ff::/64 vrf vrf-blue
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.forwarding=1
"""
    )
    topotest.neigh_gc_stale_time(r1, devs=["br100"])
    topotest.neigh_reachable_time(r1, devs=["br100"])
    topotest.neigh_reachable_time(tgen.gears["h1"], devs=["h1-eth0"])
    r1.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()

    leaf = tgen.gears["leaf"]
    logdir = os.path.join(leaf.logdir, "leaf")
    os.makedirs(logdir, exist_ok=True)
    _speaker.append(
        leaf.popen(
            ["python3", SPEAKER, "10.0.0.100", "10.0.0.1", "65000", "65000"],
            stdin=subprocess.PIPE,
            stdout=open(os.path.join(logdir, "speaker.log"), "a"),
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    )


def teardown_module(_mod):
    "Teardown the pytest environment"
    for process in _speaker:
        process.terminate()
        process.wait()
    get_topogen().stop_topology()


class Host:
    "h1 with a MAC and addresses of one test."

    def __init__(self, last):
        self.mac = "02:00:00:00:30:%02x" % last
        self.addresses = {family: SUBNETS[family] % last for family in FAMILIES}
        self.pings = []
        self.r1 = get_topogen().gears["r1"]
        self.h1 = get_topogen().gears["h1"]
        self.h1.cmd_raises("ip addr flush dev h1-eth0")
        self.h1.cmd_raises("ip link set dev h1-eth0 down address " + self.mac)

    def old_leaf(self, withdraw=False):
        "The old leaf announces the MAC with the addresses, or withdraws that."
        routes = [
            {"type": "mac-ip", "mac": self.mac, "ip": address, "l2vni": 100}
            for address in self.addresses.values()
        ]
        line = {"withdraw": withdraw, "rd": OLD_LEAF, "vtep": OLD_LEAF}
        line.update({"rmac": "02:00:00:00:0a:01", "rts": [100, 2234]})
        line["routes"] = [dict(route, l3vni=2234) for route in routes]
        assert _speaker[0].poll() is None, "the session of the old leaf is gone"
        _speaker[0].stdin.write(json.dumps(line) + "\n")
        _speaker[0].stdin.flush()

    def _row(self, family):
        "The row of the address in the kernel of r1."
        out = self.r1.cmd_raises(
            "ip -s -j neigh show %s dev br100" % self.addresses[family]
        )
        return (json.loads(out or "[]") or [{}])[0]

    def _ways_to_old_leaf(self):
        "The families with a row and a host route of the old leaf."
        ways = []
        for family in FAMILIES:
            route = self.r1.cmd_raises(
                "ip -%s -j route show vrf vrf-blue %s/%s"
                % (family[-1], self.addresses[family], LENGTHS[family][1])
            )
            if json.loads(route or "[]") and "lladdr" in self._row(family):
                ways.append(family)
        return ways

    def is_at_old_leaf(self):
        self.old_leaf()
        topotest.expect_within(
            self._ways_to_old_leaf, list(FAMILIES), 60, "h1 is at the old leaf"
        )

    def _mac_ports(self):
        rows = json.loads(self.r1.cmd_raises("bridge -j fdb show br br100"))
        return [
            row["ifname"]
            for row in rows
            if row["mac"] == self.mac and row["ifname"] == "r1-eth1"
        ]

    def mac_comes(self):
        "h1 sends a frame at r1 that says no address."
        self.h1.cmd_raises("ip link set dev h1-eth0 up")
        self.h1.cmd_raises('python3 -c "%s" %s' % (FRAME, self.mac))
        topotest.expect_within(
            self._mac_ports, ["r1-eth1"], 5, "the MAC is at r1", wait=0.1
        )

    def _last_question(self):
        "The families for which r1 has asked h1 three times, and it still waits."
        rows = {family: self._row(family) for family in FAMILIES}
        return [
            family
            for family in FAMILIES
            if rows[family].get("state") == ["PROBE"]
            and rows[family].get("probes") == 3
        ]

    def is_asked_for_the_last_time(self):
        """The kernel of r1 has sent its last question for the addresses, and does not
        know yet that nobody answers: it waits for one second more."""
        topotest.expect_within(
            self._last_question, list(FAMILIES), 5, "the last question", wait=0.1
        )

    def gets_addresses(self):
        for family in FAMILIES:
            length = LENGTHS[family][0] + (" nodad" if family == "ipv6" else "")
            self.h1.cmd_raises(
                "ip addr add %s/%s dev h1-eth0" % (self.addresses[family], length)
            )

    def sends(self):
        "h1 sends through its gateway, and gets no answer."
        for family in FAMILIES:
            self.h1.cmd_raises(
                "ip -%s route replace %s via %s"
                % (
                    family[-1],
                    BLACKHOLES[family] % ("0/24" if family == "ipv4" else "/64"),
                    GATEWAYS[family],
                )
            )
            self.pings.append(
                self.h1.popen(
                    ["ping", "-q", "-i", "0.5", BLACKHOLES[family] % "1"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )

    def _is_here(self):
        rows = json.loads(self.r1.vtysh_cmd("show evpn arp-cache vni 100 json"))
        return [
            family
            for family in FAMILIES
            if rows.get(self.addresses[family], {}).get("type") == "local"
        ]

    def expect_here(self):
        topotest.expect_within(
            self._is_here, list(FAMILIES), 10, "r1 has the addresses of h1"
        )

    def goes(self):
        for ping in self.pings:
            ping.terminate()
            ping.wait()
        self.old_leaf(withdraw=True)


@pytest.fixture(name="host")
def fixture_host(request):
    names = [item.nodeid for item in request.session.items]
    host = Host(10 + names.index(request.node.nodeid) % 200)
    yield host
    host.goes()


@pytest.mark.parametrize("old_leaf", ["withdraws", "silent"])
@pytest.mark.parametrize("address", ["first", "late"])
def test_host_comes(host, address, old_leaf):
    """h1 comes to r1 with its addresses, or gets them when r1 has asked for them in
    vain. r1 knows them once h1 has asked for its gateway."""
    host.is_at_old_leaf()
    if address == "first":
        host.gets_addresses()
    host.mac_comes()
    if old_leaf == "withdraws":
        host.old_leaf(withdraw=True)
    if address == "late":
        host.is_asked_for_the_last_time()
        host.gets_addresses()
    host.sends()
    host.expect_here()


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
