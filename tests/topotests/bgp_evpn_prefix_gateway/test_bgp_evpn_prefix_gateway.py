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
vrf-blue. resolve-gateway-ip is enable on both.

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

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import policy_model, topotest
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
        "Leaf announces routes, attrs replace what an UPDATE of it has."
        line = {
            "rd": VTEP[leaf],
            "vtep": VTEP[leaf],
            "rts": [L2VNI, L3VNI],
            "rmac": RMAC[leaf],
            "routes": routes,
        }
        line.update(attrs)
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
    "group,lost",
    [("disable", "leaf"), (None, "leaf"), (None, "segment")],
    ids=["disable-leaf-lost", "unset-leaf-lost", "unset-segment-lost"],
)
def test_gateway_behind_a_segment(fabric, group, lost):
    """The gateway is behind a segment of a and b. b is lost with all its
    routes, or leaves the segment only (it withdraws its Ethernet A-D per
    segment route, its MAC/IP route stays): the gateway's host route and the
    prefix behind it leave b, with and without a next hop group per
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
        leaves.withdraw("b", [segment])
        if lost == "leaf":
            leaves.withdraw("b", [evi])
            leaves.withdraw("b", [macip])
        _expect_kernel(r1, gateway + "/32", over_l3vni("a"), "host route, b left")
        _expect_kernel(r1, net, over_l3vni("a"), "prefix, b left")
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


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
