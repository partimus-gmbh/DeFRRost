#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra's answer about an address in the subnet of a bridge domain names that
domain, and bgpd keeps the name with the gateway IP of a prefix route (RFC 9136,
an overlay index). zebra answers again when the interface has another domain,
also if the route is the same.

    h1-eth0 -- r1-eth1   r1-eth0 -- s1 (10.0.0.0/24) -- r2-eth0, r3-eth0, r4-eth0

Both VTEPs have one bridge with a VLAN filter, br48, and one single VXLAN device,
vxlan48 with 10.10.10.<n>.

- h1 is a host of r1 in the VLANs 10, 20, 30 and 40, 10.2.<vlan>.20 and
  2001:db8:2:<vlan>::20. Behind each of them it has a prefix.
- r1 announces these prefixes with the host as the gateway IP. Its MAC/IP routes
  have no second label, so r2 reaches the hosts by the subnet and by no host route.
- r2 is under test. It imports the prefixes into two tenants:
  - red: an L3VNI and the bridge domains bd-a (VLAN 10) and bd-b (VLAN 20). The
    bridge domain alone (VLAN 40) has no tenant, its SVI is in red too,
  - meta: no L3VNI, and the bridge domain bd-m (VLAN 30).
- r3 has no EVPN, r4 has an EVPN domain without a bridge domain. bgpd and sharpd
  ask zebra about 10.0.0.1 there, on the connected subnet. Nothing but the end of
  zebra's start tells them that the subnet is of no bridge domain.

Each case first asks what forwards: bgpd's path, zebra's route and a ping. What the
show says is asked beside it and judged at the end (Names).
"""

import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import SERVICES, SERVICES_TOP, VRF_LIST, edits_ok, vrf_xpath
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# r2's VLANs: the VNI, the VRF of the SVI, the bridge domain
VLANS = {
    10: (110, "red", "bd-a"),
    20: (120, "red", "bd-b"),
    30: (130, "meta", "bd-m"),
    40: (140, "red", "alone"),
}
FAMILIES = ("ipv4", "ipv6")


def gateway(vlan, family="ipv4"):
    return "10.2.%d.20" % vlan if family == "ipv4" else "2001:db8:2:%d::20" % vlan


def behind(vlan, family="ipv4"):
    "The prefix that r1 announces with that gateway."
    if family == "ipv4":
        return "198.51.%d.0/24" % vlan
    return "2001:db8:b:%d::/64" % vlan


def target(vlan, family):
    "h1's address in it."
    return "198.51.%d.1" % vlan if family == "ipv4" else "2001:db8:b:%d::1" % vlan


def host_mac(vlan):
    return "02:00:00:00:01:%d" % vlan


def _run(router, commands):
    for command in commands:
        router.cmd_raises(command)


def _tunnel(op, vid, vni):
    return "bridge vlan %s dev vxlan48 vid %d tunnel_info id %d" % (op, vid, vni)


def _device_commands(n, vlans):
    "br48 with vxlan48, vlans: a VLAN, its VNI and the VRF of its SVI."
    commands = [
        "sysctl -w net.ipv4.conf.all.rp_filter=0",
        "sysctl -w net.ipv4.conf.default.rp_filter=0",
        # with an address of its own no port gives it another one: the kernel would
        # drop the neighbors on the VLAN devices then
        "ip link add br48 address 02:00:00:00:48:%02d type bridge stp_state 0"
        " vlan_filtering 1" % n,
        "ip link add vxlan48 type vxlan dstport 4789 local 10.10.10.%d nolearning"
        " external ttl 64" % n,
        "ip link set dev vxlan48 master br48",
        "bridge link set dev vxlan48 vlan_tunnel on",
        "bridge link set dev vxlan48 neigh_suppress on",
        "bridge link set dev vxlan48 learning off",
        "ip link set dev br48 up",
        "ip link set dev vxlan48 up",
    ]
    for vid, vni, vrf in vlans:
        commands += [
            "bridge vlan add vid %d dev br48 self" % vid,
            "bridge vlan add dev vxlan48 vid %d" % vid,
            _tunnel("add", vid, vni),
        ] + _svi_commands(n, vid, vrf)
    return commands


def _svi_commands(n, vid, vrf):
    commands = [
        "ip link add link br48 name vlan%d type vlan id %d" % (vid, vid),
        "ip link set dev vlan%d master %s" % (vid, vrf),
        "ip link set dev vlan%d up" % vid,
    ]
    return commands + (_subnet("add", n, vid, "vlan%d" % vid) if vid < 100 else [])


def _subnet(op, n, vid, device):
    return [
        "ip address %s 10.2.%d.%d/24 dev %s" % (op, vid, n, device),
        "ip address %s 2001:db8:2:%d::%d/64 dev %s%s"
        % (op, vid, n, device, " nodad" if op == "add" else ""),
    ]


def _host_commands(vid):
    "h1 in the VLAN, with the prefixes behind it."
    device = "h1-eth0.%d" % vid
    commands = [
        "ip link add link h1-eth0 name %s type vlan id %d" % (device, vid),
        "ip link set dev %s address %s" % (device, host_mac(vid)),
        "ip link set dev %s up" % device,
        "ip address add %s/24 dev %s" % (gateway(vid), device),
        "ip address add %s/64 dev %s nodad" % (gateway(vid, "ipv6"), device),
    ]
    for family in FAMILIES:
        commands.append("ip address add %s dev lo" % target(vid, family))
    return commands


def _host_of_r1_commands(vid):
    "The host in r1's bridge domain, and r1's routes to the prefixes behind it."
    mac = host_mac(vid)
    commands = [
        "bridge vlan add dev r1-eth1 vid %d" % vid,
        "bridge fdb replace %s dev r1-eth1 master static vlan %d" % (mac, vid),
    ]
    for family in FAMILIES:
        commands += [
            "ip neigh add %s lladdr %s dev vlan%d nud reachable"
            % (gateway(vid, family), mac, vid),
            "ip route add %s vrf tenant via %s dev vlan%d"
            % (behind(vid, family), gateway(vid, family), vid),
        ]
    return commands


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    topology = {"s1": ("r1", "r2", "r3", "r4"), "s2": ("r1", "h1")}
    tgen = Topogen(topology, request.module.__name__)
    tgen.start_topology()
    vlans = {
        1: [(vid, row[0], "tenant") for vid, row in VLANS.items()]
        + [(301, 3001, "tenant")],
        2: [(vid, row[0], row[1]) for vid, row in VLANS.items()] + [(302, 3002, "red")],
    }
    for n, vrfs in ((1, ("tenant",)), (2, ("red", "meta"))):
        router = tgen.gears["r%d" % n]
        for table, vrf in enumerate(vrfs, 1001):
            _run(
                router,
                [
                    "ip link add %s type vrf table %d" % (vrf, table),
                    "ip link set dev %s up" % vrf,
                ],
            )
        _run(router, _device_commands(n, vlans[n]))
        if n == 1:
            _run(router, ["ip link set dev r1-eth1 master br48"])
            for vid in VLANS:
                _run(tgen.gears["h1"], _host_commands(vid))
                _run(router, _host_of_r1_commands(vid))
        router.load_frr_config(os.path.join(CWD, "r%d/frr.conf" % n))
        _run(
            router,
            [
                "ip address add 10.10.10.%d/32 dev lo" % n,
                "ip route add 10.10.10.%d/32 via 10.0.0.%d dev r%d-eth0 onlink"
                % (3 - n, 3 - n, n),
            ],
        )
    for name in ("r3", "r4"):
        conf = os.path.join(CWD, name, "frr.conf")
        tgen.gears[name].load_frr_config(conf, extra_daemons=[("sharpd", "")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r2")
def fixture_r2(tgen):
    "r2 with the bridge domains of the start and all four gateways asked for."
    router = tgen.gears["r2"]
    down = router.check_router_running()
    if down:
        pytest.skip(down)
    for vlan, row in VLANS.items():
        for family in FAMILIES:
            _expect(
                lambda v=vlan, vrf=row[1], f=family: _is_gateway(router, vrf, v, f),
                True,
                "%s is a gateway of %s" % (gateway(vlan, family), row[1]),
            )
    return router


# State


def _expect(get, want, what, count=40):
    _, result = topotest.run_and_expect(get, want, count=count, wait=1)
    assert result == want, "%s: %s, expected %s" % (what, result, want)


def _nexthop(router, vrf, vlan, family):
    "bgpd's entry of the gateway."
    output = router.vtysh_cmd("show bgp vrf %s nexthop json" % vrf, isjson=True)
    key = gateway(vlan, family) + " evpn-gateway-ip"
    return (output or {}).get(family, {}).get(key, {})


def _is_gateway(router, vrf, vlan, family):
    return bool(_nexthop(router, vrf, vlan, family).get("isEvpnGatewayIp"))


def _place(router, vrf, vlan, family):
    return _nexthop(router, vrf, vlan, family).get("place")


def named(vlan, **other):
    "What the show has of the bridge domain that r2 has in the VLAN at the start."
    vni, vrf, name = VLANS[vlan]
    place = {"bridgeDomain": name, "domain": "dc", "vrf": vrf, "vni": vni}
    place.update(other)
    return place


class Names:
    """What the show has of the bridge domains, judged at the end of a case. After the
    first wrong name nothing more is waited for, the case goes on for the forwarding."""

    def __init__(self):
        self.wrong = []

    def expect(self, router, vlan, place):
        "The gateway of the VLAN is in place, None: in no bridge domain."
        vrf = VLANS[vlan][1]
        for family in FAMILIES:
            get = partial(_place, router, vrf, vlan, family)
            got = get()
            if got != place and not self.wrong:
                _, got = topotest.run_and_expect(get, place, count=40, wait=1)
            if got != place:
                text = "the place of %s in %s: %s, expected %s"
                self.wrong.append(text % (gateway(vlan, family), vrf, got, place))

    def judge(self):
        assert not self.wrong, "\n".join(self.wrong)


def _valid(router, vlan, family):
    "bgpd's path behind the gateway is valid."
    output = router.vtysh_cmd(
        "show bgp vrf %s %s unicast %s json"
        % (VLANS[vlan][1], family, behind(vlan, family)),
        isjson=True,
    )
    return any(path.get("valid") for path in (output or {}).get("paths", []))


def _leaves_by(router, vlan, family):
    "The devices by which zebra has the prefix in the kernel."
    prefix = behind(vlan, family)
    output = router.vtysh_cmd(
        "show %s route vrf %s %s json"
        % ("ip" if family == "ipv4" else "ipv6", VLANS[vlan][1], prefix),
        isjson=True,
    )
    return {
        nexthop.get("interfaceName")
        for route in (output or {}).get(prefix, [])
        for nexthop in route.get("nexthops", [])
        if nexthop.get("fib")
    }


def _pings(router, vlan, family):
    command = "ip vrf exec %s ping -c 1 -W 1 %s"
    out = router.cmd(command % (VLANS[vlan][1], target(vlan, family)))
    return " 0% packet loss" in out


def _expect_forwards(router, vlan, device):
    "r2 sends to the prefix behind the gateway by device, None: it does not."
    for family in FAMILIES:
        what = behind(vlan, family)
        for get, want in (
            (_valid, device is not None),
            (_leaves_by, {device} if device else set()),
            (_pings, device is not None),
        ):
            _expect(
                partial(get, router, vlan, family), want, "%s %s" % (get.__name__, what)
            )


def _subnet_route(router, vlan):
    "How long zebra has the subnet of the VLAN, and by which device."
    prefix = "10.2.%d.0/24" % vlan
    output = router.vtysh_cmd(
        "show ip route vrf %s %s json" % (VLANS[vlan][1], prefix), isjson=True
    )
    return [
        nexthop.get("interfaceIndex")
        for route in (output or {}).get(prefix, [])
        for nexthop in route.get("nexthops", [])
    ]


# Cases


@pytest.fixture(name="names")
def fixture_names():
    return Names()


@pytest.mark.parametrize("vlan", [10, 20])
def test_bridge_domain_of_a_tenant(r2, names, vlan):
    "The answer names the bridge domain, the gateway is a host of it."
    _expect_forwards(r2, vlan, "vlan%d" % vlan)
    names.expect(r2, vlan, named(vlan))
    names.judge()


def test_tenant_without_an_l3vni(r2, names):
    "So it does where the tenant has no L3VNI."
    _expect_forwards(r2, 30, "vlan30")
    names.expect(r2, 30, named(30))
    names.judge()


def test_bridge_domain_without_a_tenant(r2, names):
    "Its interface in red does not serve it: the answer names nothing."
    assert _subnet_route(r2, 40), "no route to the subnet"
    _expect_forwards(r2, 40, None)
    names.expect(r2, 40, None)
    names.judge()


def _exchange(router, back):
    "The VLANs 10 and 20 exchange their VNIs."
    left, right = VLANS[10][0], VLANS[20][0]
    if back:
        left, right = right, left
    _run(
        router,
        [
            _tunnel("del", 10, left),
            _tunnel("del", 20, right),
            _tunnel("add", 10, right),
            _tunnel("add", 20, left),
        ],
    )


def test_interface_gets_another_bridge_domain(r2, names):
    """The route to the gateway is the same, the domain of its interface is another
    one, which does not know the gateway."""
    before = _subnet_route(r2, 10)
    assert before, "no route to the subnet"
    _exchange(r2, False)
    try:
        _expect_forwards(r2, 10, None)
        _expect_forwards(r2, 20, None)
        names.expect(r2, 10, named(20))
        names.expect(r2, 20, named(10))
        assert _subnet_route(r2, 10) == before, "the route to the subnet changed"
    finally:
        _exchange(r2, True)
    _expect_forwards(r2, 10, "vlan10")
    _expect_forwards(r2, 20, "vlan20")
    names.expect(r2, 10, named(10))
    names.expect(r2, 20, named(20))
    names.judge()


def _domain(name, vni, vrf):
    entry = {"name": name, "vrf": vrf, "domain": [{"name": "dc", "evpn": {"vni": vni}}]}
    return [
        ("remove", SERVICES + "/vpls[name='%s']" % name, None),
        ("merge", SERVICES, {SERVICES_TOP: {"vpls": [entry]}}),
    ]


def test_bridge_domain_gets_another_vni(r2, names):
    "One commit gives bd-b the VNI 121, the VLAN follows."
    edits_ok(r2, _domain("bd-b", 121, "red"))
    _run(r2, [_tunnel("del", 20, 120), _tunnel("add", 20, 121)])
    try:
        _expect_forwards(r2, 20, None)
        names.expect(r2, 20, named(20, vni=121))
    finally:
        edits_ok(r2, _domain("bd-b", 120, "red"))
        _run(r2, [_tunnel("del", 20, 121), _tunnel("add", 20, 120)])
    _expect_forwards(r2, 20, "vlan20")
    names.expect(r2, 20, named(20))
    names.judge()


@pytest.mark.parametrize("path", ["/vrf", ""], ids=["its-tenant", "the-whole"])
def test_bridge_domain_is_taken_away(r2, names, path):
    "The interface and its route stay, no bridge domain of red has them."
    edits_ok(r2, [("remove", SERVICES + "/vpls[name='bd-b']" + path, None)])
    try:
        _expect_forwards(r2, 20, None)
        assert _subnet_route(r2, 20), "no route to the subnet"
        names.expect(r2, 20, None)
    finally:
        edits_ok(r2, _domain("bd-b", 120, "red"))
    _expect_forwards(r2, 20, "vlan20")
    names.expect(r2, 20, named(20))
    names.judge()


def test_interface_made_again(r2, names):
    "vlan20 goes and another one of its name comes."
    _run(r2, ["ip link del dev vlan20"])
    _expect(lambda: _subnet_route(r2, 20), [], "zebra's route to the subnet")
    _run(r2, _svi_commands(2, 20, "red"))
    _expect_forwards(r2, 20, "vlan20")
    names.expect(r2, 20, named(20))
    names.judge()


@pytest.fixture(name="macvlan")
def fixture_macvlan(r2):
    "The subnet of bd-b is on a MAC-VLAN above vlan20."
    _run(
        r2,
        _subnet("del", 2, 20, "vlan20")
        + [
            "ip link add link vlan20 name mv20 type macvlan mode private",
            "ip link set dev mv20 master red",
            "ip link set dev mv20 up",
        ]
        + _subnet("add", 2, 20, "mv20"),
    )
    index = int(r2.cmd_raises("cat /sys/class/net/mv20/ifindex"))
    _expect(lambda: _subnet_route(r2, 20), [index], "the subnet leaves by mv20")
    yield r2
    _run(r2, ["ip link del dev mv20"] + _subnet("add", 2, 20, "vlan20"))
    _expect_forwards(r2, 20, "vlan20")


def test_subnet_on_a_macvlan(macvlan, names):
    "The bridge domain is that of the interface below."
    names.expect(macvlan, 20, named(20))
    names.judge()


@pytest.mark.parametrize("daemon", ["zebra", "bgpd"])
def test_daemon_starts_again(tgen, r2, names, daemon):
    "The VLANs exchange their VNIs while the daemon is away, and once more behind it."
    kill_router_daemons(tgen, "r2", [daemon])
    _exchange(r2, False)
    try:
        start_router_daemons(tgen, "r2", [daemon])
        _expect_forwards(r2, 30, "vlan30")
        _expect_forwards(r2, 10, None)
        names.expect(r2, 10, named(20))
        names.expect(r2, 30, named(30))
    finally:
        _exchange(r2, True)
    _expect_forwards(r2, 10, "vlan10")
    names.expect(r2, 10, named(10))
    names.expect(r2, 20, named(20))
    names.judge()


def test_gateway_on_a_macvlan_forwards(macvlan):
    "The gateway is a host of the bridge domain below the MAC-VLAN."
    _expect_forwards(macvlan, 20, "mv20")


def test_gateway_behind_a_host_route_forwards(tgen, r2):
    """r1 sends its MAC/IP routes with its own L3VNI beside the VNI. So r2 has a host
    route to the gateway, by the VNI of r1's tenant, which is not red's."""
    model = "/frr-services:l3vpn/domain[name='dc']/evpn/rt2-irb-model"
    evpn = {"rt2-irb-model": {"send": "asymmetric-only"}}
    entry = {"name": "tenant", "type": "tenant"}
    entry["frr-services:l3vpn"] = {"domain": [{"name": "dc", "evpn": evpn}]}
    r1 = tgen.gears["r1"]
    edits_ok(r1, [("remove", vrf_xpath("tenant", model), None)])
    try:
        for family in FAMILIES:
            host = gateway(10, family) + ("/32" if family == "ipv4" else "/128")
            _expect(
                lambda f=family, h=host: bool(_bgp_route(r2, "red", h, f)),
                True,
                "red's route to %s" % host,
            )
        _expect_forwards(r2, 10, "vxlan48")
    finally:
        edits_ok(r1, [("merge", vrf_xpath("tenant"), {VRF_LIST: [entry]})])
    _expect_forwards(r2, 10, "vlan10")


def _bgp_route(router, vrf, prefix, family):
    "zebra's routes of bgpd to the prefix."
    command = "show %s route vrf %s %s json"
    name = "ip" if family == "ipv4" else "ipv6"
    output = router.vtysh_cmd(command % (name, vrf, prefix), isjson=True)
    routes = (output or {}).get(prefix, [])
    return [route for route in routes if route.get("protocol") == "bgp"]


def _told(router):
    "What zebra says of the neighbor's address: the subnet and its bridge domain."
    output = router.vtysh_cmd("show ip nht json", isjson=True)
    entry = (output or {}).get("default", {}).get("ipv4", {}).get("10.0.0.1", {})
    told = []
    for resolution in entry.get("resolutions", []):
        one = (resolution.get("prefix"), resolution.get("place"))
        if one not in told:
            told.append(one)
    return told


@pytest.mark.parametrize("name", ["r3", "r4"])
def test_zebra_starts_without_a_bridge_domain(tgen, name):
    """zebra knows the subnet before it has its configuration, mgmtd is away (and bgpd,
    which ends with it): whether the subnet is of a bridge domain is not known. Once
    the configuration is there it is of none."""
    router = tgen.gears[name]
    down = router.check_router_running()
    if down:
        pytest.skip(down)
    of_none = [("10.0.0.0/24", None)]
    _expect(partial(_told, router), of_none, "at the start")
    router.net.killRouterDaemons(["bgpd", "zebra", "mgmtd"])
    with pytest.raises(AssertionError, match="zebra failed to connect to mgmtd"):
        router.net.startRouterDaemons(["zebra"], replay_config=False)
    clients = partial(router.vtysh_cmd, "show zebra client summary")
    _expect(lambda: "sharp" in clients(), True, "sharpd is a client of the new zebra")
    router.vtysh_cmd("sharp watch nexthop 10.0.0.1")
    not_known = [("10.0.0.0/24", {"unknown": True})]
    _expect(partial(_told, router), not_known, "zebra without mgmtd")
    error = router.net.startRouterDaemons(["mgmtd"])
    assert not error, error
    # bgpd is still away: its question would have the address looked up for all
    _expect(partial(_told, router), of_none, "the configuration is there")
    error = router.net.startRouterDaemons(["bgpd"])
    assert not error, error
