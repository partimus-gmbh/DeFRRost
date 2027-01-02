#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An address that has moved to this VTEP, while the leaf it left has not
withdrawn its MAC/IP route. The own host has the address then, and no route
of the tenant leads to the other leaf (RFC 9135 section 7.1).

        h1        ce
         | s3      | s2
         +-- r1 ---+
              | s1
            leaves   (../bgp_evpn_prefix_gateway/route_speaker.py)

r1 is a VTEP of AS 65000 with the tenant vrf-blue (L3VNI 2234) and its bridge
domain bd100 (VNI 100, br100 with 10.30.0.1/24 and 2001:db8:30::1/64). vrf-red
imports the routes of vrf-blue. ce (AS 65010) is a neighbor of vrf-blue. h1 is a
host of bd100: each test gives it a MAC and addresses of its own, which the
leaf a has announced before. vrf-green (L3VNI 2235) imports the leaves' routes
of vrf-blue too, and some tests give it bd100. In the last tests vrf-blue and
another tenant import from each other, and each has a route of its own for the
address.
"""

import json
import os
import platform
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok, typed_merge, vrf_xpath
from lib.topogen import Topogen, get_topogen

from address_moved_common import (
    Address,
    FAMILIES,
    L2VNI,
    RMAC,
    TABLES,
    VTEP,
    l3_devices,
    leaves_start,
    leaves_stop,
    neighbor_paths,
    paths_of,
    send,
    show,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SUBNETS = {"ipv4": "10.30.0.%d/32", "ipv6": "2001:db8:30::%x/128"}
GATEWAY = {"ipv4": "10.30.0.1", "ipv6": "2001:db8:30::1"}
TENANT = "/frr-services:services/vpls[name='bd100']/vrf"
RD = "/frr-services:services/vpls[name='bd100']/domain[name='dc']/evpn/rd"
# the automatic one of bd200
RD_TAKEN = {"ipv4": {"administrator": "10.100.0.1", "assigned-number": 200}}
L3VPN = "/frr-vrf:vrf[name='vrf-blue']/frr-services:l3vpn/domain[name='dc']/evpn/l3vni"
L3VNI_GREEN = 2235
GREEN_IMPORT = (
    "/frr-vrf:vrf[name='vrf-green']/frr-services:l3vpn/domain[name='dc']/evpn"
    "/route-target/import"
)
LEAKING = "/frr-bgp:bgp/address-family/%s-unicast/vpn-leaking"


def build_topo(tgen):
    "Build function"
    for name in ("r1", "ce"):
        tgen.add_router(name)
    tgen.add_host("leaves", "10.0.0.100/24", "via 10.0.0.1")
    tgen.add_host("h1", "10.30.0.250/24", "via 10.30.0.1")
    for number, names in enumerate((("r1", "leaves"), ("r1", "ce"), ("r1", "h1")), 1):
        switch = tgen.add_switch("s%d" % number)
        for name in names:
            switch.add_link(tgen.gears[name])


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    if topotest.version_cmp(platform.release(), "4.18") < 0:
        pytest.skip("EVPN needs kernel 4.18")

    r1 = tgen.gears["r1"]
    l3_devices(r1)
    r1.cmd_raises(
        """
ip link set dev r1-eth1 master vrf-blue
ip link add br100 address 52:54:00:00:01:64 type bridge stp_state 0
ip link set dev br100 master vrf-blue
ip link add vxlan100 type vxlan id 100 dstport 4789 local 10.100.0.1 nolearning
ip link set dev vxlan100 master br100
ip link set dev r1-eth2 master br100
ip link set dev br100 up
ip link set dev vxlan100 up
ip addr add 10.30.0.1/24 dev br100
ip -6 addr add 2001:db8:30::1/64 dev br100 nodad
ip link add vrf-green type vrf table 30
ip link set dev vrf-green up
ip link add br2235 address 52:54:00:00:01:bb type bridge stp_state 0
ip link set dev br2235 master vrf-green
ip link add vxlan2235 type vxlan id 2235 dstport 4789 local 10.100.0.1 nolearning
ip link set dev vxlan2235 master br2235
ip link set dev br2235 up
ip link set dev vxlan2235 up
"""
    )
    topotest.neigh_gc_stale_time(r1, devs=["br100"])
    topotest.neigh_reachable_time(r1, devs=["br100"])
    r1.load_frr_config(
        os.path.join(CWD, "here/r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.gears["ce"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()

    leaves_start(tgen)


def teardown_module(_mod):
    "Teardown the pytest environment"
    leaves_stop()
    get_topogen().stop_topology()


class Host:
    "h1 with a MAC and addresses of one test."

    def __init__(self, last):
        self.address = Address(last, SUBNETS)
        self.mac = "02:00:00:00:30:%02x" % last
        self.h1 = get_topogen().gears["h1"]
        self.h1.cmd_raises("ip addr flush dev h1-eth0")
        # it says nothing before it has its addresses
        self.h1.cmd_raises("ip link set dev h1-eth0 down address " + self.mac)

    def announce(self, leaf, number, **more):
        "leaf has the host, with this number of MAC Mobility."
        self.address.announce(leaf, number, mac=self.mac, **more)

    def _is_here(self):
        "The families of which r1's zebra has the host here, after a word of the host."
        rows = json.loads(
            get_topogen().gears["r1"].vtysh_cmd("show evpn arp-cache vni 100 json")
        )
        here = []
        for family in FAMILIES:
            net = self.address.net(family).split("/", maxsplit=1)[0]
            if rows.get(net, {}).get("type") == "local":
                here.append(family)
            else:
                self.h1.run("ping -c 1 -w 1 %s" % GATEWAY[family])
        return here

    def speaks(self, what):
        "The host asks for its gateway, and r1 has it. No route back is needed."
        topotest.expect_within(self._is_here, list(FAMILIES), 15, what)

    def _addresses(self):
        for family in FAMILIES:
            net = self.address.net(family).split("/", maxsplit=1)[0]
            length = "24" if family == "ipv4" else "64 nodad"
            self.h1.cmd_raises("ip addr replace %s/%s dev h1-eth0" % (net, length))
        self.h1.cmd_raises("ip link set dev h1-eth0 up")

    def is_silent(self):
        "The host says nothing more here, r1 still has it."
        self.h1.cmd_raises("ip link set dev h1-eth0 down")

    def comes_unanswered(self):
        "The host is at r1 and speaks, and the tenant has another way to it."
        self._addresses()
        self.speaks("h1 is at r1")

    def comes(self):
        "The host is at r1 and speaks."
        self._addresses()
        for family in FAMILIES:
            topotest.expect_within(
                lambda: ", 0% packet loss"
                in self.h1.run("ping -c 1 -w 1 %s" % GATEWAY[family]),
                True,
                10,
                "h1 pings its gateway, " + family,
            )

    def goes(self):
        "The host is not at r1 any more, and r1 knows it."
        self.h1.cmd_raises("ip addr flush dev h1-eth0")
        for family in FAMILIES:
            net = self.address.net(family).split("/", maxsplit=1)[0]
            get_topogen().gears["r1"].cmd_raises("ip neigh del %s dev br100" % net)

    def expect_neighbor(self, count, what):
        "ce has count paths for the address."
        net = self.address.net("ipv4")
        topotest.expect_within(lambda: neighbor_paths(net), count, 10, what)

    def expect_local(self, what, vrf="vrf-blue", tables=TABLES):
        "r1 sends to the host itself, in the tenant and no way to the leaf in vrf-red."
        self.address.expect("", what, tables)
        for family in FAMILIES:
            net = self.address.net(family).split("/", maxsplit=1)[0]
            got = (
                get_topogen()
                .gears["r1"]
                .cmd_raises("ip -%s route get %s vrf %s" % (family[-1], net, vrf))
            )
            assert "dev br100" in got, "%s: %s" % (what, got)


@pytest.fixture(name="host")
def fixture_host(request):
    names = [item.nodeid for item in request.session.items]
    host = Host(10 + names.index(request.node.nodeid) % 200)
    yield host
    host.h1.cmd_raises("ip addr flush dev h1-eth0")
    for leaf in list(host.address.sent):
        host.address.withdraw(leaf)


def test_host_moves_here(host):
    """The host leaves a and speaks at r1. r1 announces it with a higher number and
    sends to it itself, though the route of a is still there. The neighbor of the
    tenant loses the host route, as when a withdraws it."""
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.expect_neighbor(1, "ce, the host is at a")
    host.comes()
    host.expect_local("the host is here")
    host.expect_neighbor(0, "ce, the host is here")
    host.address.withdraw("a")
    host.expect_local("a has withdrawn its route")


def test_host_moves_on(host):
    "The host moves to r1 and on to b: the route of b counts, that of a does not."
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.comes()
    host.expect_local("the host is here")
    host.is_silent()
    host.announce("b", 40)
    host.address.expect("b", "the host is at b")
    host.expect_neighbor(1, "ce, the host is at b")


def test_host_goes(host):
    "The host moves to r1 and goes. The route of a is all there is of it."
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.comes()
    host.expect_local("the host is here")
    host.goes()
    host.address.expect("a", "the host has gone")


def test_older_route_comes_behind(host):
    "The older route of a comes again when the host is here."
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.comes()
    host.expect_local("the host is here")
    host.address.withdraw("a")
    host.announce("a", 4)
    host.expect_local("the route of a is there again")
    host.announce("b", 3)
    host.expect_local("one more older route")


class Domain:
    "bd100, whose tenant is what the configuration says and where its SVI is."

    def __init__(self):
        self.r1 = get_topogen().gears["r1"]

    def configured(self, vrf):
        if vrf:
            edit_ok(self.r1, "replace", TENANT, {"frr-services:vrf": vrf})
        else:
            edit_ok(self.r1, "delete", TENANT)

    def device(self, vrf):
        """The kernel takes the neighbors and the IPv6 address off a device that
        moves. vrf None: the default one."""
        self.r1.cmd_raises(
            "ip link set dev br100 " + ("master " + vrf if vrf else "nomaster")
        )
        self.ready()

    def up(self, is_up):
        self.r1.cmd_raises("ip link set dev br100 " + ("up" if is_up else "down"))
        if is_up:
            self.ready()

    def ready(self):
        self.r1.cmd_raises("ip -6 addr replace 2001:db8:30::1/64 dev br100 nodad")


@pytest.fixture(name="domain")
def fixture_domain():
    domain = Domain()
    yield domain
    domain.configured("vrf-blue")
    domain.device("vrf-blue")
    domain.up(True)


def test_domain_goes_to_another_tenant(host, domain):
    """The configuration gives bd100 to vrf-green, then the SVI goes there. Its host is
    none of vrf-blue any more, which has the route of a, and is one of vrf-green."""
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.comes()
    host.expect_local("the host is here")
    domain.configured("vrf-green")
    host.address.expect("a", "the host is in no domain of vrf-blue")
    host.address.expect("a", "nor in one of vrf-green", ("vrf-green",), kernel=False)
    domain.device("vrf-green")
    host.speaks("h1 is in vrf-green")
    host.expect_local("the host is in vrf-green", "vrf-green", ("vrf-green",))
    host.address.expect("a", "vrf-blue has the route of a alone")


def test_domain_gets_its_first_tenant(host, domain):
    "bd100 has a host and no tenant, its SVI is in the default VRF. Then it gets one."
    domain.configured(None)
    domain.device(None)
    host.announce("a", 4)
    host.comes_unanswered()
    host.address.expect("a", "bd100 is of no tenant")
    domain.configured("vrf-blue")
    host.address.expect("a", "the SVI is not in vrf-blue")
    domain.device("vrf-blue")
    host.speaks("h1 is in vrf-blue")
    host.expect_local("bd100 is vrf-blue's")


@pytest.mark.parametrize("how", ["down", "default-vrf"])
def test_svi_leaves_its_tenant(host, domain, how):
    "The SVI of bd100 goes down or out of vrf-blue, and comes back."
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.comes()
    host.expect_local("the host is here")
    if how == "down":
        domain.up(False)
    else:
        domain.device(None)
    host.address.expect("a", "vrf-blue has the route of a alone")
    if how == "down":
        domain.up(True)
    else:
        domain.device("vrf-blue")
    host.speaks("h1 is in vrf-blue again")
    host.expect_local("the SVI is there again")


def test_domain_loses_its_rd(host):
    """bd100 gets the RD that bd200 has: it announces nothing any more, so the route of
    a is the only one that is told. With its own RD the host is here again."""
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.comes()
    host.expect_local("the host is here")
    r1 = get_topogen().gears["r1"]
    edit_ok(r1, "replace", RD, {"frr-services:rd": RD_TAKEN})
    try:
        host.address.expect("a", "bd100 has no RD")
    finally:
        edit_ok(r1, "delete", RD)
    host.expect_local("bd100 has its RD again")


def test_l3vni_goes_down(host):
    """The L3VNI of the tenant goes down and comes up, and bd100 keeps its host: the
    tenant imports nothing meanwhile."""
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.comes()
    host.expect_local("the host is here")
    r1 = get_topogen().gears["r1"]
    r1.cmd_raises("ip link set dev vxlan2234 down")
    try:
        for family in FAMILIES:
            topotest.expect_within(
                lambda: paths_of(family, host.address.net(family), "vrf-blue"),
                {},
                10,
                "vrf-blue without its L3VNI",
            )
    finally:
        r1.cmd_raises("ip link set dev vxlan2234 up")
    host.expect_local("the L3VNI is there again")


def test_tenant_loses_its_l3vni(host):
    """The configuration takes the L3VNI off the tenant and gives it back. A tenant
    without one has no bridge domains here, but it imports by its route targets."""
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.comes()
    host.expect_local("the host is here")
    r1 = get_topogen().gears["r1"]
    edit_ok(r1, "delete", L3VPN)
    try:
        host.address.expect("a", "without an L3VNI", ("vrf-blue",), kernel=False)
    finally:
        edit_ok(r1, "replace", L3VPN, {"frr-services:l3vni": 2234})
    host.expect_local("the L3VNI is there again")


def route_target(number):
    return {"as2": [{"global-admin": 65000, "local-admin": number}]}


def leaks(r1, vrf, data):
    "The edit that adds data to the leaks of vrf, in both families."
    families = {family + "-unicast": {"vpn-leaking": data} for family in FAMILIES}
    return typed_merge(r1, vrf, {"frr-bgp:bgp": {"address-family": families}})


def distinguisher(number):
    return {"ipv4": {"administrator": "10.100.0.1", "assigned-number": number}}


class ByName:
    "vrf-red and vrf-blue import from each other by name. vrf-red has a network."

    vrf = "vrf-red"

    def __init__(self, r1):
        self.r1 = r1
        self.nets = {}

    def start(self, address):
        self.nets = {family: address.net(family) for family in FAMILIES}
        networks = {
            family + "-unicast": {"network": [{"prefix": net}]}
            for family, net in self.nets.items()
        }
        other = {"import-from-instance": [{"instance": self.vrf}]}
        edits_ok(
            self.r1,
            [
                leaks(
                    self.r1,
                    self.vrf,
                    {"export-route-distinguisher": distinguisher(20)},
                ),
                leaks(self.r1, "vrf-blue", other),
                typed_merge(
                    self.r1,
                    self.vrf,
                    {
                        "frr-bgp:bgp": {
                            "network-requires-rib-route": False,
                            "address-family": networks,
                        }
                    },
                ),
            ],
        )

    def end(self):
        bgp = vrf_xpath(self.vrf, "/frr-bgp:bgp")
        edits = [("remove", bgp + "/network-requires-rib-route", None)]
        for family, net in self.nets.items():
            leak = LEAKING % family
            edits += [
                (
                    "remove",
                    vrf_xpath("vrf-blue", leak)
                    + "/import-from-instance[instance='%s']" % self.vrf,
                    None,
                ),
                (
                    "remove",
                    vrf_xpath(self.vrf, leak) + "/export-route-distinguisher",
                    None,
                ),
                (
                    "remove",
                    "%s/address-family/%s-unicast/network[prefix='%s']"
                    % (bgp, family, net),
                    None,
                ),
            ]
        edits_ok(self.r1, edits)


class ByRouteTarget:
    """vrf-green and vrf-blue import from each other by route targets. vrf-green has the
    route of a host of its own, of the leaf c."""

    vrf = "vrf-green"

    def __init__(self, r1):
        self.r1 = r1
        self.routes = []

    def _way(self, number, other):
        return {
            "export-to-vpn": True,
            "import-from-vpn": True,
            "export-label": 1000 + number,
            "export-route-target": route_target(number),
            "import-route-target": route_target(other),
            "evpn-route-next-hop": "direct",
        }

    def start(self, address):
        # a family that is imported by name leaks nothing by route target
        edits = [
            (
                "remove",
                vrf_xpath("vrf-red", LEAKING % family) + "/import-from-instance",
                None,
            )
            for family in FAMILIES
        ]
        green = dict(self._way(20, 10))
        green["export-route-distinguisher"] = distinguisher(20)
        edits += [
            leaks(self.r1, self.vrf, green),
            leaks(self.r1, "vrf-blue", self._way(10, 20)),
            (
                "replace",
                GREEN_IMPORT,
                {"frr-services:import": route_target(L3VNI_GREEN)},
            ),
        ]
        edits_ok(self.r1, edits)
        for family in FAMILIES:
            route = {"type": "mac-ip", "mac": "02:00:00:00:31:01"}
            route.update({"l2vni": L2VNI + 1, "l3vni": L3VNI_GREEN})
            route["ip"] = address.net(family).split("/", maxsplit=1)[0]
            self.routes.append(route)
        line = {"rd": VTEP["c"], "vtep": VTEP["c"], "rmac": RMAC["c"]}
        line.update({"rts": [L3VNI_GREEN], "routes": self.routes})
        send(line)

    def end(self):
        send({"withdraw": True, "rd": VTEP["c"], "routes": self.routes})
        edits = []
        for family in FAMILIES:
            edits.append(
                ("remove", vrf_xpath(self.vrf, LEAKING % family), None),
            )
            edits += [
                (
                    "remove",
                    vrf_xpath("vrf-blue", LEAKING % family) + "/" + leaf,
                    None,
                )
                for leaf in self._way(10, 20)
            ]
        edits += [
            (
                "replace",
                GREEN_IMPORT,
                {"frr-services:import": route_target(2234)},
            ),
            leaks(
                self.r1,
                "vrf-red",
                {
                    "import-from-instance": [
                        {"instance": "vrf-blue", "evpn-route-next-hop": "direct"}
                    ]
                },
            ),
        ]
        edits_ok(self.r1, edits)


@pytest.fixture(name="partner", params=[ByName, ByRouteTarget])
def fixture_partner(host, request):
    "A tenant that has a route of its own for the address, and leaks to vrf-blue and back."
    r1 = get_topogen().gears["r1"]
    partner = request.param(r1)
    try:
        partner.start(host.address)
        yield partner
    finally:
        if not r1.check_router_running():
            partner.end()


def paths_there(vrf, family, net):
    "The paths of net in vrf: (it leads to the leaf a, it is outdated)."
    out = show("show bgp vrf %s %s unicast %s" % (vrf, family, net))
    return sorted(
        (
            any(VTEP["a"] in hop["ip"] for hop in path["nexthops"]),
            bool(path.get("outdated")),
        )
        for path in out.get("paths", [])
    )


def test_host_of_two_tenants_moves_here(host, partner):
    """Two tenants import from each other and each has a route of its own for the
    address. The host of vrf-blue moves here and goes again: the route of a is outdated
    in both tenants meanwhile, and the route of the other tenant in none."""
    r1 = get_topogen().gears["r1"]

    def expect(outdated, what):
        def look():
            return {
                (vrf, family): paths_there(vrf, family, host.address.net(family))
                for vrf in ("vrf-blue", partner.vrf)
                for family in FAMILIES
            }

        want = {
            (vrf, family): [(False, False), (True, outdated)]
            for vrf in ("vrf-blue", partner.vrf)
            for family in FAMILIES
        }
        assert not r1.check_router_running(), what
        topotest.expect_within(look, want, 15, what)

    host.announce("a", 4)
    expect(False, "the host is at a")
    host.comes_unanswered()
    expect(True, "the host is here")
    host.goes()
    expect(False, "the host has gone")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
