#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What a VTEP does with a received EVPN IP prefix route (type 5) that names a
gateway IP (RFC 9136 section 3.2), when the routes of the gateway come, go,
move and contradict each other.

        ce      core
         |        |
      s2 +---+----+
             |
          +--+--+         +-----+
          | r1  |         | r2  |
          +--+--+         +--+--+
             |               |
      s1 ----+-------+-------+
                     |
                   leaves   (route_speaker.py)

r1 and r2 are VTEPs of AS 65000 with the tenant vrf-blue (L3VNI 2234). r1
has the bridge domain bd100 (VNI 100, br100 with 10.20.0.1/24 and
2001:db8:20::1/64), r2 has none. "leaves" is one host that speaks for the
leaves a, b and c (VTEPs 10.100.0.11, .12, .13) to both: over iBGP from
10.0.0.100, and as AS 65002 from 10.0.0.101. ce (AS 65010) and core (AS
65000) are neighbors of vrf-blue on r1. vrf-red on r1 imports the routes of
vrf-blue. gateway-ip-resolution is strict on both.

Leaf c sends the prefix routes, and a gateway is a host behind a or b. So
the kernel's next hop of a prefix tells who decided it: a or b by the
gateway, c by the BGP next hop of the prefix route, which must not carry
the traffic of a route with a gateway.

Every test uses a gateway and prefixes of its own and withdraws its routes.
"""

import ipaddress
import json
import os
import platform
import subprocess
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import policy_model, topotest
from lib.common_config import kill_router_daemons
from lib.mgmt_edit import config_loads_ok, edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SPEAKER = os.path.join(CWD, "route_speaker.py")
VRF = "vrf-blue"
L3VNI = 2234
L2VNI = 100
L3_SVI = "br2234"
L2_SVI = "br100"
VTEP = {"a": "10.100.0.11", "b": "10.100.0.12", "c": "10.100.0.13"}
RMAC = {"a": "02:00:00:00:0a:01", "b": "02:00:00:00:0b:01", "c": "02:00:00:00:0c:01"}
# the leaves' address and AS in each kind of session
SESSIONS = {"ibgp": ("10.0.0.100", 65000), "ebgp": ("10.0.0.101", 65002)}
PEER_IP = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
SEGMENT = "03443839ffff01000001"
FAMILY = {4: "ipv4", 6: "ipv6"}

_speakers = {}


def build_topo(tgen):
    "Build function"
    for rname in ("r1", "r2", "ce", "core"):
        tgen.add_router(rname)
    tgen.add_host("leaves", "10.0.0.100/24", "via 10.0.0.1")
    fabric = tgen.add_switch("s1")
    for node in ("r1", "r2", "leaves"):
        fabric.add_link(tgen.gears[node])
    tenant = tgen.add_switch("s2")
    for node in ("r1", "ce", "core"):
        tenant.add_link(tgen.gears[node])


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    if topotest.version_cmp(platform.release(), "4.18") < 0:
        pytest.skip("EVPN needs kernel 4.18")

    for num, rname in enumerate(("r1", "r2"), start=1):
        tgen.net[rname].cmd_raises(
            """
ip link add {vrf} type vrf table 10
ip link set dev {vrf} up
ip link add {svi} address 52:54:00:00:0{n}:ba type bridge stp_state 0
ip link set dev {svi} master {vrf}
ip link add vxlan{vni} type vxlan id {vni} dstport 4789 local 10.100.0.{n} nolearning
ip link set dev vxlan{vni} master {svi}
ip link set dev {svi} up
ip link set dev vxlan{vni} up
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.forwarding=1
""".format(
                vrf=VRF, svi=L3_SVI, vni=L3VNI, n=num
            )
        )
    tgen.net["r1"].cmd_raises(
        """
ip link add vrf-red type vrf table 20
ip link set dev vrf-red up
ip link set dev r1-eth1 master {vrf}
ip link add {svi} address 52:54:00:00:01:64 type bridge stp_state 0
ip link set dev {svi} master {vrf}
ip addr add 10.20.0.1/24 dev {svi}
ip link add vxlan100 type vxlan id 100 dstport 4789 local 10.100.0.1 nolearning
ip link set dev vxlan100 master {svi}
ip link set dev {svi} up
ip link set dev vxlan100 up
ip -6 addr add 2001:db8:20::1/64 dev {svi} nodad
""".format(
            vrf=VRF, svi=L2_SVI
        )
    )
    tgen.net["leaves"].cmd_raises("ip addr add 10.0.0.101/24 dev leaves-eth0")

    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()

    for rname, peer_ip in PEER_IP.items():
        for kind, (local_ip, local_as) in SESSIONS.items():
            _start_speaker(tgen, rname, kind, [local_ip, peer_ip, str(local_as)])


def teardown_module(_mod):
    "Teardown the pytest environment"
    for process in _speakers.values():
        process.terminate()
        process.wait()
    _speakers.clear()
    get_topogen().stop_topology()


def _start_speaker(tgen, rname, kind, args):
    leaves = tgen.gears["leaves"]
    logdir = os.path.join(leaves.logdir, "leaves")
    os.makedirs(logdir, exist_ok=True)
    logfile = os.path.join(logdir, "speaker-{}-{}.log".format(rname, kind))
    _speakers[(rname, kind)] = leaves.popen(
        ["python3", SPEAKER] + args + ["65000"],
        stdin=subprocess.PIPE,
        stdout=open(logfile, "a"),
        stderr=subprocess.STDOUT,
        universal_newlines=True,
    )


class Leaves:
    "What the leaves have announced to one router, to be withdrawn at the end."

    def __init__(self, router):
        self.router = router
        self.sent = {}

    def _send(self, kind, line):
        process = _speakers[(self.router.name, kind)]
        assert process.poll() is None, "the leaves' {} session is gone".format(kind)
        process.stdin.write(json.dumps(line) + "\n")
        process.stdin.flush()

    def announce(self, leaf, routes, kind="ibgp", **attrs):
        "Leaf announces routes, attrs replace what an UPDATE of it has, rmac=None: no MAC."
        line = {
            "rd": VTEP[leaf],
            "vtep": VTEP[leaf],
            "rts": [L2VNI, L3VNI],
            "rmac": RMAC[leaf],
            "routes": routes,
        }
        line.update(attrs)
        if line["rmac"] is None:
            del line["rmac"]
        # an UPDATE has 4096 octets at most
        for start in range(0, len(routes), 50):
            self._send(kind, dict(line, routes=routes[start : start + 50]))
        for spec in routes:
            key = (kind, leaf, _route_key(spec))
            self.sent[key] = spec

    def withdraw(self, leaf, routes, kind="ibgp"):
        self._send(kind, {"withdraw": True, "rd": VTEP[leaf], "routes": routes})
        for spec in routes:
            self.sent.pop((kind, leaf, _route_key(spec)), None)

    def withdraw_all(self):
        for (kind, leaf, _), spec in list(self.sent.items()):
            self.withdraw(leaf, [spec], kind)


def _route_key(spec):
    "The fields of a route that are its key."
    fields = ("type", "esi", "tag", "mac", "ip", "prefix", "l2vni")
    if spec["type"] in ("mac-ip", "prefix"):
        fields = ("type", "tag", "mac", "ip", "prefix")
    return tuple(spec.get(field) for field in fields)


def host(addr, l3vni=L3VNI, **more):
    "The MAC/IP route of a host of bd100, l3vni None: without the L3VNI."
    last = ipaddress.ip_address(addr).packed[-1]
    mac = "02:00:00:00:{:02x}:{:02x}".format(_version(addr), last)
    spec = {"type": "mac-ip", "mac": mac, "ip": addr, "l2vni": L2VNI, "l3vni": l3vni}
    return dict(spec, **more)


def prefix(net, gateway=None):
    "An IP prefix route of vrf-blue."
    return {"type": "prefix", "prefix": net, "gateway": gateway, "l3vni": L3VNI}


def _version(net):
    return 6 if ":" in net else 4


def _bgp_paths(router, net, vrf=VRF):
    "The BGP paths of net in vrf as (valid, best, next hop addresses)."
    out = json.loads(
        router.vtysh_cmd(
            "show bgp vrf {} {} unicast {} json".format(vrf, FAMILY[_version(net)], net)
        )
    )
    return [
        (
            bool(path.get("valid")),
            bool(path.get("bestpath", {}).get("overall")),
            sorted({nh.get("ip") for nh in path.get("nexthops", [])}),
        )
        for path in out.get("paths", [])
    ]


def _kernel(router, net, vrf=VRF):
    """The kernel's next hops of net in vrf as sorted (gateway, device), []
    without a route. A mapped IPv6 gateway is written as its IPv4 address."""
    rows = json.loads(
        router.cmd_raises(
            "ip -{} -j route show vrf {} {}".format(_version(net), vrf, net)
        )
        or "[]"
    )
    hops = [hop for row in rows for hop in row.get("nexthops", [row])]
    return sorted(
        (
            (hop.get("gateway") or hop.get("via", {}).get("host") or "on-link").replace(
                "::ffff:", ""
            ),
            hop.get("dev"),
        )
        for hop in hops
    )


def over_l3vni(*leaves):
    "The kernel's next hops of a route to leaves over the L3VNI."
    return sorted((VTEP[leaf], L3_SVI) for leaf in leaves)


def _expect_kernel(router, net, hops, what, vrf=VRF, count=30):
    "The kernel gets exactly hops for net, within count seconds."
    ok, got = topotest.run_and_expect(
        lambda: _kernel(router, net, vrf), hops, count=count, wait=1
    )
    assert ok, "{}: the kernel of {} has {} through {}, not {}, bgpd has {}".format(
        what, router.name, net, got, hops, _bgp_paths(router, net, vrf)
    )


def _expect_settled(router, wanted, what, hold=10, count=40):
    """The kernel's next hops of each prefix of wanted become the ones it
    names and stay so for hold looks in a row, a second apart."""
    seen = {"good": 0, "changes": [], "last": None}

    def _look():
        got = {net: _kernel(router, net) for net in wanted}
        if got != seen["last"]:
            seen["changes"].append(got)
            seen["last"] = got
        seen["good"] = seen["good"] + 1 if got == wanted else 0
        return seen["good"] >= hold

    ok, _ = topotest.run_and_expect(_look, True, count=count, wait=1)
    assert ok, "{}: {} does not settle on {}, {} states seen, the last {}".format(
        what, router.name, wanted, len(seen["changes"]), seen["changes"][-3:]
    )


def _expect_paths(router, net, paths, what, vrf=VRF):
    "bgpd's paths of net in vrf become exactly paths."
    ok, got = topotest.run_and_expect(
        lambda: sorted(_bgp_paths(router, net, vrf)), sorted(paths), count=30, wait=1
    )
    assert ok, "{}: bgpd of {} has {} as {}, not {}".format(
        what, router.name, net, got, paths
    )


@pytest.fixture(name="fabric")
def fixture_fabric():
    """fabric(rname): the leaves towards r1 or r2. At the end their routes are
    withdrawn and gone from the kernel."""
    tgen = get_topogen()
    used = {}

    def _leaves(rname):
        return used.setdefault(rname, Leaves(tgen.gears[rname]))

    yield _leaves
    for leaves in used.values():
        nets = {spec["prefix"] for spec in leaves.sent.values() if "prefix" in spec}
        nets |= {
            "{}/{}".format(spec["ip"], 128 if ":" in spec["ip"] else 32)
            for spec in leaves.sent.values()
            if "ip" in spec
        }
        leaves.withdraw_all()
        for net in nets:
            topotest.run_and_expect(
                lambda net=net: _bgp_paths(leaves.router, net), [], count=30, wait=1
            )


def test_the_configuration_loads():
    "frr.conf, its YANG section included, loaded without a refusal."
    for router in get_topogen().routers().values():
        config_loads_ok(router)


def test_convergence():
    "Every session is established."
    tgen = get_topogen()

    def _up(router, cmd, peers):
        out = json.loads(router.vtysh_cmd(cmd)).get("peers", {})
        return {peer: out.get(peer, {}).get("state") for peer in peers}

    evpn = [local_ip for local_ip, _ in SESSIONS.values()]
    for rname, cmd, peers in (
        ("r1", "show bgp l2vpn evpn summary json", evpn),
        ("r2", "show bgp l2vpn evpn summary json", evpn),
    ):
        want = {peer: "Established" for peer in peers}
        ok, got = topotest.run_and_expect(
            lambda r=rname, c=cmd, p=peers: _up(tgen.gears[r], c, p),
            want,
            count=90,
            wait=1,
        )
        assert ok, "{}: {}".format(rname, got)

    def _tenant():
        out = json.loads(
            tgen.gears["r1"].vtysh_cmd(
                "show bgp vrf {} ipv4 unicast summary json".format(VRF)
            )
        )
        peers = out.get("peers", {})
        return {peer: peers[peer].get("state") for peer in peers}

    want = {"192.168.9.2": "Established", "192.168.9.3": "Established"}
    ok, got = topotest.run_and_expect(_tenant, want, count=90, wait=1)
    assert ok, "r1 {}: {}".format(VRF, got)


def _es_nexthop_group(router, value):
    "The domain's es-host-routes-use-nexthop-group, None removes it."
    leaf = "es-host-routes-use-nexthop-group"
    root = "/frr-services:services"
    if value is None:
        path = "/domain[name='dc']/evpn/multihoming/" + leaf
        edit_ok(router, "remove", root + path)
        return
    domain = {"name": "dc", "evpn": {"multihoming": {leaf: value}}}
    edit_ok(router, "merge", root, {"frr-services:services": {"domain": [domain]}})


@pytest.mark.parametrize(
    "gone,stays", [("b", "a"), ("a", "b")], ids=["second", "first"]
)
@pytest.mark.parametrize(
    "group,lost",
    [("disable", "leaf"), (None, "leaf"), (None, "segment")],
    ids=["disable-leaf-lost", "unset-leaf-lost", "unset-segment-lost"],
)
def test_gateway_behind_a_segment(fabric, group, lost, gone, stays):
    """The gateway is behind a segment of a and b. One of them is lost with
    all its routes, or leaves the segment only (it withdraws its Ethernet A-D
    per segment route, its MAC/IP route stays): the gateway's host route and
    the prefix behind it leave it, with and without a next hop group per
    segment."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.15", "100.6.0.0/24"
    segment = {"type": "segment", "esi": SEGMENT}
    evi = {"type": "evi", "esi": SEGMENT, "l2vni": L2VNI}
    macip = host(gateway, esi=SEGMENT)
    if group:
        _es_nexthop_group(r1, group)
    try:
        for leaf in ("a", "b"):
            leaves.announce(leaf, [segment], **{"esi-label": True})
            leaves.announce(leaf, [evi])
            leaves.announce(leaf, [macip])
        both = over_l3vni("a", "b")
        _expect_kernel(r1, gateway + "/32", both, "host route, both leaves")
        leaves.announce("c", [prefix(net, gateway)])
        _expect_kernel(r1, net, both, "prefix, both leaves")
        leaves.withdraw(gone, [segment])
        if lost == "leaf":
            leaves.withdraw(gone, [evi])
            leaves.withdraw(gone, [macip])
        left = over_l3vni(stays)
        _expect_kernel(r1, gateway + "/32", left, "host route, one left")
        _expect_kernel(r1, net, left, "prefix, one left")
    finally:
        if group:
            _es_nexthop_group(r1, None)


def _hide_from_bgpd(router, prefix):
    """The map of the tenant that keeps next hops in prefix from what bgpd tracks
    there, None removes it."""
    path = vrf_xpath(VRF, "/frr-router:router/next-hop-tracking/ipv4-filter")
    if prefix is None:
        edit_ok(router, "remove", path)
        edit_ok(router, "remove", policy_model.at_route_map("TRACKED"))
        edit_ok(router, "remove", policy_model.at_prefix_list("ipv4", "HIDDEN"))
        return
    hidden = policy_model.condition(
        "frr-route-map:ipv4-next-hop-prefix-list", {"list-name": "HIDDEN"}
    )
    tracked = policy_model.route_map(
        "TRACKED",
        policy_model.entry(10, "deny", matches=[hidden]),
        policy_model.entry(20, "permit"),
    )
    plist = policy_model.prefix_list(
        "ipv4", "HIDDEN", policy_model.prefix(5, "permit", prefix)
    )
    by_protocol = {"protocol": [{"name": "bgp", "route-map": "TRACKED"}]}
    tracking = {"next-hop-tracking": {"ipv4-filter": by_protocol}}
    tenant = {"name": VRF, "frr-router:router": tracking}
    edits_ok(
        router,
        [
            (
                "merge",
                policy_model.FILTERS,
                policy_model.filters(prefix_lists=[plist]),
            ),
            (
                "merge",
                policy_model.ROUTE_MAPS,
                policy_model.route_maps(tracked),
            ),
            ("merge", vrf_xpath(VRF), {"frr-vrf:vrf": [tenant]}),
        ],
    )


def test_leaf_that_bgpd_does_not_see(fabric):
    """A route-map keeps leaf b's next hop from bgpd. b leaves the segment: what
    bgpd sees of the gateway is as before, and the prefix leaves b as the
    gateway's host route does."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.16", "100.7.0.0/24"
    segment = {"type": "segment", "esi": SEGMENT}
    evi = {"type": "evi", "esi": SEGMENT, "l2vni": L2VNI}
    _hide_from_bgpd(r1, VTEP["b"] + "/32")
    try:
        for leaf in ("a", "b"):
            leaves.announce(leaf, [segment], **{"esi-label": True})
            leaves.announce(leaf, [evi])
            leaves.announce(leaf, [host(gateway, esi=SEGMENT)])
        both = over_l3vni("a", "b")
        _expect_kernel(r1, gateway + "/32", both, "host route, both leaves")
        leaves.announce("c", [prefix(net, gateway)])
        _expect_kernel(r1, net, both, "prefix, both leaves")
        leaves.withdraw("b", [segment])
        _expect_kernel(r1, gateway + "/32", over_l3vni("a"), "host route, b left")
        _expect_kernel(r1, net, over_l3vni("a"), "prefix, b left")
    finally:
        _hide_from_bgpd(r1, None)


def _marked(router, net):
    "Whether zebra has net in vrf-blue as a route that may lead to a gateway."
    shown = router.vtysh_cmd("show ip route vrf {} {} json".format(VRF, net))
    for entry in json.loads(shown or "{}").get(net, []):
        if entry.get("protocol") == "bgp" and entry.get("installed"):
            return entry.get("gatewaySource", False)
    return None


def _answered(router, gateway):
    "What zebra answered bgpd about the route to gateway in vrf-blue."
    shown = router.vtysh_cmd("show bgp vrf {} nexthop json".format(VRF))
    table = json.loads(shown).get(FAMILY[_version(gateway)], {})
    entry = table.get(gateway + " evpn-gateway-ip", {})
    return entry.get("resolvedPrefix"), entry.get("gatewaySource")


@pytest.mark.parametrize("segment", [False, True], ids=["one-leaf", "segment"])
def test_host_route_is_a_source(fabric, segment):
    """The host route of a MAC/IP route may lead to a gateway, the same route of
    an IP prefix route may not. zebra has the word with the route, bgpd with the
    answer about the gateway, also when the word is all that changes."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.17", "100.8.0.0/24"
    route = gateway + "/32"
    more = {}
    if segment:
        more["esi"] = SEGMENT
        leaves.announce(
            "a", [{"type": "segment", "esi": SEGMENT}], **{"esi-label": True}
        )
        leaves.announce("a", [{"type": "evi", "esi": SEGMENT, "l2vni": L2VNI}])
    leaves.announce("a", [host(gateway, **more)])
    leaves.announce("c", [prefix(net, gateway)])
    _expect_kernel(r1, route, over_l3vni("a"), "host route")
    ok, got = topotest.run_and_expect(
        lambda: (_marked(r1, route), _answered(r1, gateway)),
        (True, (route, "yes")),
        count=30,
        wait=1,
    )
    assert ok, "of a MAC/IP route: {}".format(got)

    leaves.announce("a", [prefix(route)])
    leaves.withdraw("a", [host(gateway, **more)])
    ok, got = topotest.run_and_expect(
        lambda: (_marked(r1, route), _answered(r1, gateway)[1]),
        (False, None),
        count=30,
        wait=1,
    )
    assert ok, "of an IP prefix route: {}".format(got)
    _expect_kernel(r1, route, over_l3vni("a"), "host route of an IP prefix route")


def _expect_paths(router, net, paths, what, vrf=VRF):
    "bgpd's paths of net in vrf become exactly paths."
    ok, got = topotest.run_and_expect(
        lambda: sorted(_bgp_paths(router, net, vrf)), sorted(paths), count=30, wait=1
    )
    assert ok, "{}: bgpd of {} has {} as {}, not {}".format(
        what, router.name, net, got, paths
    )


def test_ipv4_prefix_with_an_ipv6_next_hop(fabric):
    """The BGP next hop of the prefix route is an IPv6 address: it says
    nothing about the traffic, the gateway does."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.12", "100.3.0.0/24"
    leaves.announce("a", [host(gateway)])
    _expect_kernel(r1, gateway + "/32", over_l3vni("a"), "the gateway's host route")
    leaves.announce("c", [prefix(net, gateway)], vtep="2001:db8:100::13")
    _expect_paths(r1, net, [(True, True, [gateway])], "IPv6 next hop")
    _expect_kernel(r1, net, over_l3vni("a"), "IPv6 next hop")


@pytest.mark.parametrize(
    "gateway,net",
    [("10.77.0.13", "100.4.0.0/24"), ("10.20.0.13", "100.4.1.0/24")],
    ids=["gateway-elsewhere", "gateway-in-the-subnet"],
)
def test_prefix_from_an_external_neighbor(fabric, gateway, net):
    """The prefix route comes over a single-hop eBGP session. Its gateway is
    reached by the host route that resolved it, also where the gateway is in
    no connected subnet and where a connected subnet covers it."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    leaves.announce("a", [host(gateway)])
    _expect_kernel(r1, gateway + "/32", over_l3vni("a"), "the gateway's host route")
    leaves.announce("c", [prefix(net, gateway)], kind="ebgp", vtep=SESSIONS["ebgp"][0])
    _expect_paths(r1, net, [(True, True, [gateway])], "from eBGP")
    _expect_kernel(r1, net, over_l3vni("a"), "from eBGP")


def test_colored_prefix_follows_a_move(fabric):
    "A prefix route with a color follows its gateway like any other."
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.14", "100.5.0.0/24"
    leaves.announce("a", [host(gateway)])
    leaves.announce("c", [prefix(net, gateway)], color=77)
    _expect_kernel(r1, net, over_l3vni("a"), "colored, gateway behind a")
    leaves.announce("b", [host(gateway)])
    leaves.withdraw("a", [host(gateway)])
    _expect_kernel(r1, net, over_l3vni("b"), "colored, gateway moved to b")


def _rib_route_map(router, name):
    path = vrf_xpath(VRF, "/frr-bgp:bgp/address-family/ipv4-unicast/rib-route-map")
    if name is None:
        edit_ok(router, "remove", path)
        edit_ok(router, "remove", "/frr-route-map:lib/route-map[name='TO-RIB']")
        return
    rib_map = {"address-family": {"ipv4-unicast": {"rib-route-map": name}}}
    entry = {"name": VRF, "frr-bgp:bgp": rib_map}
    edit_ok(router, "merge", vrf_xpath(VRF), {"frr-vrf:vrf": [entry]})


def test_rib_route_map_keeps_the_gateway(fabric):
    """A rib-route-map that sets next hop and metric: the metric is set, the
    traffic goes on through the gateway that was judged."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.24", "100.15.0.0/24"
    leaves.announce("a", [host(gateway)])
    leaves.announce("b", [host("10.20.0.124")])
    _expect_kernel(r1, gateway + "/32", over_l3vni("a"), "the gateway's host route")
    _expect_kernel(r1, "10.20.0.124/32", over_l3vni("b"), "the other host route")
    actions = [
        {
            "action": "frr-route-map:ipv4-next-hop",
            "rmap-set-action": {"ipv4-address": "10.20.0.124"},
        },
        {"action": "frr-route-map:set-metric", "rmap-set-action": {"value": 321}},
    ]
    match = {
        "condition": "frr-route-map:ipv4-prefix-list",
        "rmap-match-condition": {"list-name": "BEHIND"},
    }
    entries = [
        {
            "sequence": 10,
            "action": "permit",
            "match-condition": [match],
            "set-action": actions,
        },
        {"sequence": 20, "action": "permit"},
    ]
    plist = {
        "type": "ipv4",
        "name": "BEHIND",
        "entry": [{"sequence": 5, "action": "permit", "ipv4-prefix": net}],
    }
    maps = {"route-map": [{"name": "TO-RIB", "entry": entries}]}
    edits_ok(
        r1,
        [
            (
                "merge",
                "/frr-filter:lib",
                {"frr-filter:lib": {"prefix-list": [plist]}},
            ),
            ("merge", "/frr-route-map:lib", {"frr-route-map:lib": maps}),
        ],
    )
    _rib_route_map(r1, "TO-RIB")
    try:
        leaves.announce("c", [prefix(net, gateway)])

        def _metric():
            out = json.loads(
                r1.vtysh_cmd("show ip route vrf {} {} json".format(VRF, net))
            )
            return [entry.get("metric") for entry in out.get(net, [])]

        ok, got = topotest.run_and_expect(_metric, [321], count=30, wait=1)
        assert ok, "zebra's metric of {} is {}".format(net, got)
        _expect_kernel(r1, net, over_l3vni("a"), "with a rib-route-map")
    finally:
        _rib_route_map(r1, None)


def test_many_prefixes_follow_one_gateway(fabric):
    """200 prefixes through one gateway: not installed before the gateway is
    known, then through its leaf, through the next one when it moves, not
    at all while it is withdrawn, and again when it is back. No prefix
    route is sent again."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway = "10.20.0.10"
    nets = ["100.1.{}.0/24".format(num) for num in range(200)]
    leaves.announce("c", [prefix(net, gateway) for net in nets])
    _expect_paths(r1, nets[-1], [(False, False, [gateway])], "gateway unknown")
    assert _kernel(r1, nets[-1]) == []

    def _all():
        rows = json.loads(r1.cmd_raises("ip -j route show vrf {}".format(VRF)))
        got = {row["dst"]: row.get("gateway") for row in rows}
        return {got.get(net) for net in nets}

    def _step(what, hops):
        ok, got = topotest.run_and_expect(_all, hops, count=30, wait=1)
        assert ok, "{}: the prefixes are through {}, not {}".format(what, got, hops)

    leaves.announce("a", [host(gateway)])
    _step("gateway behind a", {VTEP["a"]})
    leaves.announce("b", [host(gateway)])
    leaves.withdraw("a", [host(gateway)])
    _step("gateway moved to b", {VTEP["b"]})
    leaves.withdraw("b", [host(gateway)])
    _step("gateway withdrawn", {None})
    leaves.announce("a", [host(gateway)])
    _step("gateway back behind a", {VTEP["a"]})


@pytest.mark.parametrize(
    "gateway,net",
    [("10.20.0.11", "100.2.0.0/24"), ("2001:db8:20::11", "2001:db8:a2::/64")],
    ids=["ipv4", "ipv6"],
)
def test_leaf_without_the_bridge_domain(fabric, gateway, net):
    """r2 has only the L3VNI: it has the gateway's host route, which is what
    resolves the gateway."""
    r2 = get_topogen().gears["r2"]
    leaves = fabric("r2")
    leaves.announce("a", [host(gateway)])
    host_net = "{}/{}".format(gateway, 128 if ":" in gateway else 32)
    _expect_kernel(r2, host_net, over_l3vni("a"), "the gateway's host route")
    leaves.announce("c", [prefix(net, gateway)])
    _expect_kernel(r2, net, over_l3vni("a"), "a prefix behind the gateway")


def test_gateway_taken_from_a_prefix_and_given_back(fabric):
    """A prefix with an unknown gateway is sent again without a gateway: it
    is used at once, through c. With the gateway again it is not used until
    the gateway is known."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.16", "100.7.0.0/24"
    leaves.announce("c", [prefix(net, gateway)])
    _expect_paths(r1, net, [(False, False, [gateway])], "gateway unknown")
    leaves.announce("c", [prefix(net)])
    _expect_kernel(r1, net, over_l3vni("c"), "without a gateway")
    leaves.announce("c", [prefix(net, gateway)])
    _expect_paths(r1, net, [(False, False, [gateway])], "gateway unknown again")
    _expect_kernel(r1, net, [], "gateway unknown again")
    leaves.announce("a", [host(gateway)])
    _expect_kernel(r1, net, over_l3vni("a"), "gateway known")


def test_chain_of_gateways(fabric):
    """A gateway known only as a host prefix behind another gateway does not
    resolve."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    first, second, net = "10.20.0.17", "10.20.0.117", "100.8.0.0/24"
    leaves.announce("a", [host(first)])
    leaves.announce("c", [prefix(second + "/32", first)])
    _expect_kernel(r1, second + "/32", over_l3vni("a"), "a host behind a gateway")
    leaves.announce("c", [prefix(net, second)])
    _expect_paths(r1, net, [(False, False, [second])], "behind the second gateway")
    _expect_kernel(r1, net, [], "behind the second gateway")


def test_host_prefix_through_itself(fabric):
    """A better host prefix of the gateway names the gateway itself. The
    host route made from the MAC/IP route stays, and a prefix behind the
    gateway with it. Both follow the gateway when it moves."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.18", "100.9.0.0/24"
    wanted = {gateway + "/32": over_l3vni("a"), net: over_l3vni("a")}
    leaves.announce("a", [host(gateway)])
    leaves.announce("c", [prefix(net, gateway)])
    _expect_settled(r1, wanted, "before the host prefix", hold=2)
    leaves.announce("c", [prefix(gateway + "/32", gateway)], **{"local-pref": 200})
    _expect_settled(r1, wanted, "with a host prefix through itself")
    leaves.announce("b", [host(gateway)])
    leaves.withdraw("a", [host(gateway)])
    wanted = {gateway + "/32": over_l3vni("b"), net: over_l3vni("b")}
    _expect_settled(r1, wanted, "the gateway moved to b", hold=3)
    paths = [(False, False, [gateway]), (True, True, [VTEP["b"]])]
    _expect_paths(r1, gateway + "/32", paths, "the gateway moved to b")


def test_two_host_prefixes_through_each_other(fabric):
    """x is announced through y and y through x, both better than the
    MAC/IP routes the two have: the MAC/IP routes stay."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    one, two = "10.20.0.19", "10.20.0.119"
    wanted = {one + "/32": over_l3vni("a"), two + "/32": over_l3vni("b")}
    leaves.announce("a", [host(one)])
    leaves.announce("b", [host(two)])
    _expect_settled(r1, wanted, "before the host prefixes", hold=2)
    routes = [prefix(one + "/32", two), prefix(two + "/32", one)]
    leaves.announce("c", routes, **{"local-pref": 200})
    _expect_settled(r1, wanted, "with host prefixes through each other")


def test_prefix_that_hides_its_gateway(fabric):
    """The gateway is known on the connected subnet only (its MAC/IP route
    has no L3VNI). A longer prefix than the subnet covers the gateway and
    goes through it: it is not used, a prefix elsewhere is."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.197", "100.10.0.0/24"
    wanted = {net: [(gateway, L2_SVI)]}
    leaves.announce("a", [host(gateway, l3vni=None)], rts=[L2VNI])
    leaves.announce("c", [prefix(net, gateway)])
    _expect_settled(r1, wanted, "before the longer prefix", hold=2)
    leaves.announce("c", [prefix("10.20.0.192/28", gateway)])
    wanted["10.20.0.192/28"] = []
    _expect_settled(r1, wanted, "with a longer prefix over the gateway")


MODE = "/evpn/gateway-ip-resolution/mode"
TENANT_MODE = "/frr-services:l3vpn/domain[name='dc']/evpn/ip-prefix-routes/gateway-ip-resolution/mode"


def _mode_edit(level, mode):
    "The edit that gives gateway-ip-resolution of level this mode, None: unset."
    if level == "domain":
        services = "/frr-services:services"
        evpn = {"gateway-ip-resolution": {"mode": mode}}
        data = {
            "frr-services:services": {"domain": [{"name": "dc", "evpn": evpn}]},
        }
        leaf = services + "/domain[name='dc']" + MODE
        merge = ("merge", services, data)
    else:
        evpn = {"ip-prefix-routes": {"gateway-ip-resolution": {"mode": mode}}}
        l3vpn = {"domain": [{"name": "dc", "evpn": evpn}]}
        entry = {"name": VRF, "frr-services:l3vpn": l3vpn}
        leaf = vrf_xpath(VRF, TENANT_MODE)
        merge = ("merge", vrf_xpath(VRF), {"frr-vrf:vrf": [entry]})
    return merge if mode else ("remove", leaf, None)


@pytest.mark.parametrize(
    "level,other",
    [("domain", None), ("tenant", "strict"), ("tenant", "disabled")],
    ids=["domain", "tenant-of-strict", "tenant-of-disabled"],
)
def test_mode_changes(fabric, level, other):
    """One gateway is known from a MAC/IP route, one from an IP prefix route
    without a gateway and one from an IP prefix route with a gateway. Every
    change of the mode decides about the prefixes that are there already, and a
    tenant's own mode wins over the one of its domain."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    known, routed, chained = "10.99.0.70", "10.99.0.71", "10.99.0.72"
    nets = {known: "100.46.0.0/24", routed: "100.47.0.0/24", chained: "100.48.0.0/24"}
    unset = other or "extended"
    through = {
        "disabled": (),
        "strict": (known,),
        "extended": (known, routed),
    }
    edits = [_mode_edit(level, "strict")]
    if other:
        edits.append(_mode_edit("domain", other))
    edits_ok(r1, edits)
    try:
        leaves.announce("a", [host(known), prefix(routed + "/32")])
        leaves.announce("c", [prefix(chained + "/32", known)])
        leaves.announce("c", [prefix(net, gw) for gw, net in nets.items()])
        # each ordered pair of two of the four once
        for mode in (
            "strict",
            "extended",
            "strict",
            "disabled",
            "extended",
            "disabled",
            None,
            "extended",
            None,
            "strict",
            None,
            "disabled",
            "strict",
        ):
            edits_ok(r1, [_mode_edit(level, mode)])
            wanted = {
                net: over_l3vni("a") if gw in through[mode or unset] else []
                for gw, net in nets.items()
            }
            _expect_settled(r1, wanted, "mode {}".format(mode), hold=2)
    finally:
        edits = [_mode_edit("domain", "strict")]
        if other:
            edits.append(_mode_edit("tenant", None))
        edits_ok(r1, edits)


@pytest.mark.parametrize("mode", ["strict", "extended", "disabled", None])
def test_mode_and_a_prefix_without_a_router_mac(fabric, mode):
    """RFC 9136 Table 1: a route with a gateway IP has no Router's MAC. It is used as one
    that has one beside the gateway, which 3.2 ignores: strict, extended and unset
    install both, disabled none. A route without either has no way to its VTEP."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateways = ("10.99.0.75", "2001:db8:99::75")
    # {gateway: (without a Router's MAC, with one)}
    nets = {
        gateways[0]: ("100.75.0.0/24", "100.75.1.0/24"),
        gateways[1]: ("2001:db8:7500::/64", "2001:db8:7501::/64"),
    }
    direct = {"rmac": "100.75.2.0/24", "none": "100.75.3.0/24"}
    edits_ok(r1, [_mode_edit("domain", mode)])
    try:
        leaves.announce("a", [host(gateway) for gateway in gateways])
        for gateway, (without, beside) in nets.items():
            leaves.announce("c", [prefix(without, gateway)], rmac=None)
            leaves.announce("c", [prefix(beside, gateway)])
        leaves.announce("c", [prefix(direct["none"])], rmac=None)
        # the last one: with it the others have been read
        leaves.announce("c", [prefix(direct["rmac"])])
        wanted = {
            net: [] if mode == "disabled" else over_l3vni("a")
            for pair in nets.values()
            for net in pair
        }
        wanted[direct["rmac"]] = over_l3vni("c")
        wanted[direct["none"]] = []
        _expect_settled(r1, wanted, "mode {}".format(mode), hold=3)
    finally:
        edits_ok(r1, [_mode_edit("domain", "strict")])


def test_mode_extended_follows_the_host_route(fabric):
    """The host route of the gateway changes from an IP prefix route to one with a
    gateway of its own, to a MAC/IP route and back while the mode is extended."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    known, gateway, net = "10.99.0.73", "10.99.0.74", "100.49.0.0/24"
    edits_ok(r1, [_mode_edit("domain", "extended")])
    try:
        leaves.announce("a", [host(known), prefix(gateway + "/32")])
        leaves.announce("c", [prefix(net, gateway)])
        _expect_kernel(r1, net, over_l3vni("a"), "by an IP prefix route")
        sources = "a MAC/IP route or an IP prefix route without a gateway"
        _expect_shown(r1, gateway, "resolved", "by the host route of " + sources)
        leaves.announce("a", [prefix(gateway + "/32", known)])
        _expect_kernel(r1, net, [], "by an IP prefix route with a gateway")
        # such a route is not used where it leads to a gateway that is asked for
        _expect_shown(r1, gateway, "no-route", "no route to it")
        leaves.withdraw("a", [prefix(gateway + "/32", known)])
        leaves.announce("b", [host(gateway)])
        _expect_kernel(r1, net, over_l3vni("b"), "by a MAC/IP route")
        leaves.withdraw("b", [host(gateway)])
        _expect_kernel(r1, net, [], "without a route")
        leaves.announce("a", [prefix(gateway + "/32")])
        _expect_kernel(r1, net, over_l3vni("a"), "by an IP prefix route again")
    finally:
        edits_ok(r1, [_mode_edit("domain", "strict")])


def _aggregate(vrf, net):
    "The xpath of the aggregate net of vrf."
    return vrf_xpath(
        vrf,
        "/frr-bgp:bgp/address-family/ipv4-unicast"
        "/aggregate[prefix='{}']".format(net),
    )


def _hides(router, net, gateway, what):
    "The gateway that each path of net hides, and whether the text says so."
    command = "show bgp vrf {} ipv4 unicast {}".format(VRF, net)
    paths = json.loads(router.vtysh_cmd(command + " json")).get("paths", [])
    line = "Hides the gateway {}, not {}".format(gateway, what)
    return [path.get("hidesGateway") for path in paths], line in router.vtysh_cmd(
        command
    )


@pytest.mark.parametrize("vrf", [VRF, "vrf-red"], ids=["own", "leaked"])
def test_aggregate_that_hides_the_gateway(fabric, vrf):
    """An aggregate inside the connected subnet covers the gateway. While a prefix asks
    for the gateway, one of vrf-blue itself is announced and not installed, and one
    that vrf-blue has from vrf-red is not valid there. Before and after they are."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net, aggregate = "10.20.0.140", "100.41.0.0/24", "10.20.0.128/27"
    leaking = "/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking"
    back = vrf_xpath(VRF, leaking + "/import-from-instance[instance='vrf-red']")
    leaf = "export-route-distinguisher"
    rd = vrf_xpath("vrf-red", leaking + "/" + leaf)
    as2 = {"administrator": 65000, "assigned-number": 77}
    own = vrf == VRF
    # from vrf-red: that one knows which of its routes is the most specific
    hops = [("on-link", None if own else "vrf-red")]
    there, hidden = [(True, True, ["0.0.0.0"])], [(own, own, ["0.0.0.0"])]
    edits = [
        (
            "merge",
            _aggregate(vrf, aggregate),
            {"frr-bgp:aggregate": [{"prefix": aggregate}]},
        )
    ]
    undo = [("remove", _aggregate(vrf, aggregate), None)]
    if not own:
        entry = {"frr-bgp:import-from-instance": [{"instance": "vrf-red"}]}
        edits += [
            ("merge", rd, {"frr-bgp:" + leaf: {"as2": as2}}),
            ("merge", back, entry),
        ]
        undo += [("remove", back, None), ("remove", rd, None)]
    edits_ok(r1, edits)
    try:
        leaves.announce("a", [host(gateway, l3vni=None)], rts=[L2VNI])
        leaves.announce("b", [prefix("10.20.0.150/32")])
        _expect_paths(r1, aggregate, there, "nobody asks for the gateway")
        _expect_kernel(r1, aggregate, hops, "nobody asks for the gateway")

        leaves.announce("c", [prefix(net, gateway)])
        wanted = {net: [(gateway, L2_SVI)], aggregate: []}
        _expect_settled(r1, wanted, "behind the gateway")
        _expect_paths(r1, aggregate, hidden, "behind the gateway")
        assert _hides(r1, aggregate, gateway, "installed" if own else "used") == (
            [gateway],
            True,
        )

        leaves.withdraw("c", [prefix(net, gateway)])
        _expect_paths(r1, aggregate, there, "nobody asks for the gateway any more")
        _expect_kernel(r1, aggregate, hops, "nobody asks for the gateway any more")
    finally:
        edits_ok(r1, undo)


def test_static_route_does_not_vouch(fabric):
    """The bridge domain knows the gateway, but the tenant forwards it by a
    static route to another host of the subnet."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.21", "100.11.0.0/24"
    static = vrf_xpath(
        VRF, "/frr-static:static-routes/route[prefix='{}/32']".format(gateway)
    )
    route = {"prefix": gateway + "/32", "gateway": [{"address": "10.20.0.99"}]}
    entry = {"name": VRF, "frr-static:static-routes": {"route": [route]}}
    edit_ok(r1, "merge", vrf_xpath(VRF), {"frr-vrf:vrf": [entry]})
    try:
        hops = [("10.20.0.99", L2_SVI)]
        _expect_kernel(r1, gateway + "/32", hops, "the static route")
        leaves.announce("a", [host(gateway, l3vni=None)], rts=[L2VNI])
        leaves.announce("c", [prefix(net, gateway)])
        _expect_paths(r1, net, [(False, False, [gateway])], "gateway by a static route")
        _expect_kernel(r1, net, [], "gateway by a static route")
    finally:
        edit_ok(r1, "remove", static)


def test_covering_route_does_not_vouch(fabric):
    """The bridge domain knows the gateway, which is in no connected subnet,
    and the tenant forwards it by a wider prefix route of another leaf."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.77.0.22", "100.12.0.0/24"
    leaves.announce("b", [prefix("10.77.0.0/24")])
    _expect_kernel(r1, "10.77.0.0/24", over_l3vni("b"), "the covering prefix")
    leaves.announce("a", [host(gateway, l3vni=None)], rts=[L2VNI])
    leaves.announce("c", [prefix(net, gateway)])
    _expect_paths(r1, net, [(False, False, [gateway])], "gateway by a wider prefix")
    _expect_kernel(r1, net, [], "gateway by a wider prefix")


def test_own_address_as_gateway(fabric):
    """The gateway is r1's own address on br100, which another leaf has as
    well (an anycast gateway) and announces."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.1", "100.13.0.0/24"
    leaves.announce("a", [host(gateway, l3vni=None)], rts=[L2VNI])
    leaves.announce("c", [prefix(net, gateway)])
    _expect_paths(r1, net, [(False, False, [gateway])], "gateway is r1 itself")
    _expect_kernel(r1, net, [], "gateway is r1 itself")


def test_gateway_known_under_another_ethernet_tag(fabric):
    """bd100 is a VLAN-based domain (RFC 7432 section 6.1), so a MAC/IP route
    with an Ethernet tag is no binding of it."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.23", "100.14.0.0/24"
    leaves.announce("a", [host(gateway, l3vni=None, tag=5)], rts=[L2VNI])
    leaves.announce("c", [prefix(net, gateway)])
    _expect_paths(r1, net, [(False, False, [gateway])], "MAC/IP route with tag 5")
    _expect_kernel(r1, net, [], "MAC/IP route with tag 5")


def _shown(router, gateway):
    "What r1 says of the gateway in vrf-blue: the state of the JSON, the line of the text."
    shown = router.vtysh_cmd("show bgp vrf {} nexthop json".format(VRF))
    table = json.loads(shown).get(FAMILY[_version(gateway)], {})
    entry = table.get(gateway + " evpn-gateway-ip", {})
    text = router.vtysh_cmd("show bgp vrf {} nexthop {}".format(VRF, gateway))
    lines = [line.strip() for line in text.splitlines() if "Gateway: " in line]
    return entry.get("gatewayState"), lines


def _expect_shown(router, gateway, state, line):
    wanted = (state, ["Gateway: " + line])
    _, shown = topotest.run_and_expect(
        lambda: _shown(router, gateway), wanted, count=30, wait=1
    )
    assert shown == wanted, "{}: {}".format(gateway, shown)


@pytest.mark.parametrize(
    "gateway,state,line",
    [
        ("10.99.0.1", "no-route", "no route to it"),
        ("10.20.0.1", "own-address", "an address of this router"),
        (
            "10.20.0.60",
            "no-source",
            "bridge domain of VNI 100 has no MAC/IP route of it",
        ),
    ],
    ids=["no-route", "own-address", "no-binding"],
)
def test_show_says_why_a_gateway_is_not_used(fabric, gateway, state, line):
    "The next-hop table names the state of a gateway and what is missing."
    r1 = get_topogen().gears["r1"]
    fabric("r1").announce("c", [prefix("100.42.0.0/24", gateway)])
    _expect_shown(r1, gateway, state, line)


def test_show_says_by_what_a_gateway_is_used(fabric):
    "By its bridge domain, by its host route, or by a host route that is no source."
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway = "10.20.0.61"
    other = "10.99.0.61"
    leaves.announce("c", [prefix("100.43.0.0/24", gateway)])
    leaves.announce("a", [host(gateway, l3vni=None)], rts=[L2VNI])
    _expect_shown(r1, gateway, "resolved", "in the bridge domain of VNI 100")
    leaves.announce("a", [host(gateway)])
    _expect_shown(r1, gateway, "resolved", "by the host route of a MAC/IP route")
    leaves.announce("c", [prefix("100.44.0.0/24", other)])
    leaves.announce("b", [prefix(other + "/32")])
    line = "its host route is not of a MAC/IP route"
    _expect_shown(r1, other, "no-source", line)
    leaves.withdraw("b", [prefix(other + "/32")])
    leaves.announce("b", [prefix("10.99.0.0/24")])
    _expect_shown(r1, other, "not-bound", "only the bgp route 10.99.0.0/24 leads to it")


def test_show_names_the_gateway_that_a_route_hides(fabric):
    "A route that is not used because it covers a gateway says which one."
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.197", "10.20.0.192/28"
    leaves.announce("a", [host(gateway, l3vni=None)], rts=[L2VNI])
    leaves.announce("c", [prefix(net, gateway), prefix("100.45.0.0/24", gateway)])
    for shown, wanted in ((net, ([gateway], True)), ("100.45.0.0/24", ([None], False))):
        _, result = topotest.run_and_expect(
            lambda shown=shown: _hides(r1, shown, gateway, "used"),
            wanted,
            count=30,
            wait=1,
        )
        assert result == wanted, "{}: {}".format(shown, result)


def test_next_hop_announced_in_the_tenant(fabric):
    """What r1 tells the neighbors of vrf-blue: the internal one gets the
    gateway as next hop, the external one, in another subnet than the
    gateway, gets r1. A prefix without a gateway has r1 for both. A prefix
    whose gateway is lost is withdrawn from both."""
    tgen = get_topogen()
    leaves = fabric("r1")
    gateway, net, plain = "10.20.0.25", "100.16.0.0/24", "100.17.0.0/24"

    def _expect(what, nets):
        for rname, route, next_hop in nets:
            want = [(next_hop is not None, next_hop)] if next_hop else []

            def _got(rname=rname, route=route):
                paths = _bgp_paths(tgen.gears[rname], route, "default")
                return [(True, hop) for _, _, hops in paths for hop in hops]

            ok, got = topotest.run_and_expect(_got, want, count=30, wait=1)
            assert ok, "{}: {} has {} with {}, not {}".format(
                what, rname, route, got, want
            )

    own = "192.168.9.1"
    leaves.announce("a", [host(gateway)])
    leaves.announce("c", [prefix(net, gateway), prefix(plain)])
    _expect(
        "gateway known",
        [
            ("ce", plain, own),
            ("core", plain, own),
            ("ce", net, own),
            ("core", net, gateway),
        ],
    )
    leaves.withdraw("a", [host(gateway)])
    _expect(
        "gateway lost", [("ce", net, None), ("core", net, None), ("ce", plain, own)]
    )


def test_copy_in_another_tenant_follows(fabric):
    """vrf-red imports the routes of vrf-blue and forwards them by a lookup
    in vrf-blue. Its copy of a prefix with a gateway comes and goes with the
    gateway, and stays while the gateway moves."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.26", "100.18.0.0/24"
    lookup = [("on-link", VRF)]

    leaves.announce("c", [prefix(net, gateway)])
    _expect_paths(r1, net, [(False, False, [gateway])], "gateway unknown")
    assert _bgp_paths(r1, net, "vrf-red") == []
    leaves.announce("a", [host(gateway)])
    _expect_kernel(r1, net, over_l3vni("a"), "in vrf-blue, behind a")
    _expect_kernel(r1, net, lookup, "in vrf-red, behind a", vrf="vrf-red")
    leaves.announce("b", [host(gateway)])
    leaves.withdraw("a", [host(gateway)])
    _expect_kernel(r1, net, over_l3vni("b"), "in vrf-blue, behind b")
    _expect_kernel(r1, net, lookup, "in vrf-red, behind b", vrf="vrf-red")
    leaves.withdraw("b", [host(gateway)])
    _expect_kernel(r1, net, [], "in vrf-red, gateway lost", vrf="vrf-red")
    _expect_paths(r1, net, [], "in vrf-red, gateway lost", vrf="vrf-red")


def test_better_host_route_does_not_vouch(fabric):
    """The gateway's MAC/IP route is there, but the tenant forwards it by a
    better host prefix of another leaf, which names no owner of the address:
    the prefix behind it is not used. It is when the host prefix goes."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.28", "100.20.0.0/24"
    better = prefix(gateway + "/32")
    leaves.announce("a", [host(gateway)])
    leaves.announce("b", [better], **{"local-pref": 200})
    _expect_kernel(r1, gateway + "/32", over_l3vni("b"), "the host prefix")
    leaves.announce("c", [prefix(net, gateway)])
    _expect_paths(r1, net, [(False, False, [gateway])], "gateway by a host prefix")
    _expect_kernel(r1, net, [], "gateway by a host prefix")
    leaves.withdraw("b", [better])
    _expect_kernel(r1, gateway + "/32", over_l3vni("a"), "the MAC/IP route")
    _expect_kernel(r1, net, over_l3vni("a"), "gateway by its MAC/IP route")


def _sent_packets(router, device):
    "The packets that router sent on the device."
    rows = json.loads(router.cmd_raises("ip -s -j link show dev " + device))
    return rows[0]["stats64"]["tx"]["packets"]


def test_leaked_prefix_goes_by_its_tenant(fabric):
    """vrf-red has the prefix from vrf-blue with its own next hop, not by vrf-blue's
    device. The gateway is a host of vrf-blue: that vrf-red has another way to the same
    address says nothing about the prefix."""
    r1 = get_topogen().gears["r1"]
    direct = vrf_xpath(
        "vrf-red",
        "/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking"
        "/import-from-instance[instance='vrf-blue']/evpn-route-next-hop",
    )
    leaves = fabric("r1")
    gateway, net = "10.20.0.40", "100.40.0.0/24"
    r1.cmd_raises(
        """
ip link add red0 type dummy
ip link set dev red0 master vrf-red
ip addr add 10.30.0.1/24 dev red0
ip link set dev red0 up
ip neigh add 10.30.0.2 lladdr 02:00:00:00:30:02 dev red0 nud permanent
ip route add vrf vrf-red {}/32 via 10.30.0.2 dev red0
""".format(
            gateway
        )
    )
    try:
        edits_ok(r1, [("merge", direct, {"frr-bgp:evpn-route-next-hop": "direct"})])
        leaves.announce("a", [host(gateway)])
        leaves.announce("c", [prefix(net, gateway)])
        _expect_kernel(r1, net, over_l3vni("a"), "in the gateway's tenant")
        other = [("10.30.0.2", "red0")]
        _expect_kernel(r1, gateway + "/32", other, "vrf-red's own way", vrf="vrf-red")
        _expect_kernel(r1, net, over_l3vni("a"), "leaked", vrf="vrf-red")

        before = {dev: _sent_packets(r1, dev) for dev in ("vxlan2234", "red0")}
        r1.cmd("ip vrf exec vrf-red ping -c 20 -i 0.1 -W 1 -I 10.30.0.1 100.40.0.1")
        sent = {dev: _sent_packets(r1, dev) - before[dev] for dev in before}
        assert sent["vxlan2234"] >= 20, "to the leaf: {}".format(sent)
        assert sent["red0"] < 20, "to vrf-red's host: {}".format(sent)
    finally:
        edits_ok(r1, [("remove", direct, None)])
        r1.cmd("ip link del dev red0")


def test_restart_of_zebra_that_keeps_the_routes(fabric):
    """zebra is killed and a new one, started to keep the kernel's routes, does not know
    at first which of them may lead to a gateway. ce sends to the prefix all the time:
    each packet goes to the leaf, and ce does not hear of the prefix again."""
    r1, ce = (get_topogen().gears[name] for name in ("r1", "ce"))
    leaves = fabric("r1")
    gateway, net = "10.20.0.62", "100.46.0.0/24"
    leaves.announce("a", [host(gateway)])
    leaves.announce("c", [prefix(net, gateway)])
    _expect_kernel(r1, net, over_l3vni("a"), "before the restart")
    heard = "show bgp ipv4 unicast {} json".format(net)

    def _heard():
        paths = json.loads(ce.vtysh_cmd(heard)).get("paths", [])
        return [path["lastUpdate"]["epoch"] for path in paths]

    topotest.run_and_expect(lambda: len(_heard()), 1, count=30, wait=1)
    # the epoch is made of two clocks, for one path it can differ by a second
    time.sleep(3)
    before, start = _sent_packets(r1, "vxlan2234"), int(time.time())
    count = 2500
    ping = ce.popen("ping -q -i 0.01 -c {} -W 1 100.46.0.1".format(count))
    kill_router_daemons(r1.tgen, "r1", ["zebra"], save_config=False)
    r1.cmd_raises(
        "cd {} && /usr/lib/frr/zebra -K20 --command-log-always --log file:zebra.log"
        " --log-level debug -d </dev/null >/dev/null 2>&1".format(r1.gearlogdir)
    )
    ping.wait()
    sent = _sent_packets(r1, "vxlan2234") - before
    assert sent >= count, "{} of {} packets went to the leaf".format(sent, count)
    told = _heard()
    assert len(told) == 1 and told[0] < start - 1, "ce heard of the prefix again"
    _expect_shown(r1, gateway, "resolved", "by the host route of a MAC/IP route")
    _expect_kernel(r1, net, over_l3vni("a"), "after the restart")


def test_l3vni_moves_to_another_bridge(fabric):
    """The VXLAN device of the L3VNI goes to another bridge of vrf-blue: the
    gateway's host route and the prefix behind it go over that bridge. It
    stays there, so this is the last test."""
    r1 = get_topogen().gears["r1"]
    leaves = fabric("r1")
    gateway, net = "10.20.0.27", "100.19.0.0/24"
    leaves.announce("a", [host(gateway)])
    leaves.announce("c", [prefix(net, gateway)])
    _expect_kernel(r1, net, over_l3vni("a"), "over the first bridge")
    r1.cmd_raises(
        """
ip link add br2235 address 52:54:00:00:01:bb type bridge stp_state 0
ip link set dev br2235 master {vrf}
ip link set dev br2235 up
ip link set dev vxlan{vni} master br2235
""".format(
            vrf=VRF, vni=L3VNI
        )
    )
    hops = [(VTEP["a"], "br2235")]
    _expect_kernel(r1, gateway + "/32", hops, "the host route over the other bridge")
    _expect_kernel(r1, net, hops, "the prefix over the other bridge")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
