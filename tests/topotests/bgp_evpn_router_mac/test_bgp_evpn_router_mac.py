#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The router MAC of a route, and the tunnel address it stands beside.

pe1 and pe2 share a segment in the VRF underlay. Both have the bridge domain
bd100 of the tenant red, with a gateway, and red's L3VNI 500. At pe1 the
VXLAN device of 100 has another source address than that of 500, and red's
own network and the subnet of bd100 come from red's connected routes. h1 is
behind pe1's bd100.

A macvlan on the SVI of 500 makes pe1's router MAC an anycast one. Then the
primary pair, an address and a MAC, stands in the routes that name pe1 alone:
red's prefixes and the MAC/IP route of the SVI's own address.

- With one router MAC at two addresses all routed packets go to one of them.
  When it is lost, what the other one still serves is lost too. With a MAC
  for each address both paths stand for themselves.
- One edit of the primary pair moves it in both kinds of routes.
- A new MAC of the SVI comes to the peer in every route of the tenant.
- A route with a MAC of this node is not imported, as long as a device of
  this node has it, and only as long.
- A router MAC can be written on each VXLAN endpoint. Then it stands beside the
  address of that endpoint in every route, and in no other.
- A written router MAC is this node's own while a route can have it.
"""

import contextlib
import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import (
    kill_router_daemons,
    required_linux_kernel_version,
    start_router_daemons,
)
from lib.mgmt_edit import config_loads_ok, edits_ok, edits_refused
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

PES = ("pe1", "pe2")
HOST_MAC = "00:00:5e:00:53:01"
HOST = "172.16.100.11"
SUBNET = "172.16.100.0"
SVI_IP = "172.16.100.2"
GATEWAY = "172.16.100.1"
GATEWAY_MAC = "00:00:5e:00:01:01"
RMAC = {"pe1": "00:00:5e:00:53:51", "pe2": "00:00:5e:00:53:52"}
NEW_RMAC = "00:00:5e:00:53:53"
ANYCAST_RMAC = "00:00:5e:00:01:05"
WRITTEN_RMAC = "00:00:5e:00:53:71"
OTHER_MAC = "00:00:5e:00:53:81"
NETWORK = {"pe1": "10.100.1.1", "pe2": "10.100.2.1"}
# pe1's tunnel sources, its router ID and an address to write as its own
TENANT, BRIDGE, ROUTER_ID = "10.0.0.10", "10.0.0.11", "10.0.0.1"
WRITTEN = "10.0.0.21"
PRIMARY_IP = (
    "/frr-vrf:vrf[name='red']/frr-services:l3vpn/domain[name='dc']"
    "/evpn/advertise-primary-ip"
)

SERVICES = "/frr-services:services"
ENDPOINT = SERVICES + "/domain[name='dc']/transport/vxlan/endpoint[name='%s']"
# where red and bd100 name their endpoint
USERS = {
    "red": "/frr-vrf:vrf[name='red']/frr-services:l3vpn/domain[name='dc']",
    "bd100": SERVICES + "/vpls[name='bd100']/domain[name='dc']",
}

# the routed packets pe2 sends, by outer destination
COUNTERS = """
table inet outer {
    %s
    chain out {
        type filter hook output priority 0;
        %s
    }
}
""" % (
    "\n    ".join(
        "counter to%s {}" % a.split(".")[-1] for a in (TENANT, BRIDGE, ROUTER_ID)
    ),
    "\n        ".join(
        'oifname "pe2-eth0" ip daddr %s udp dport 4789 @th,96,24 500 counter name to%s'
        % (a, a.split(".")[-1])
        for a in (TENANT, BRIDGE, ROUTER_ID)
    ),
)


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in PES:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name], nodeif="%s-eth0" % name)
    tgen.add_host("h1", HOST + "/24", "via " + GATEWAY)
    tgen.add_link(tgen.gears["h1"], tgen.gears["pe1"], "h1-eth0", "acc100")


def _overlay(pe):
    number = int(pe.name[2:])
    for vni, source in ((100, BRIDGE), (500, TENANT)):
        source = source if pe.name == "pe1" else "10.0.0.2"
        mac = RMAC[pe.name] if vni == 500 else "00:00:5e:00:53:6%d" % number
        pe.cmd_raises("ip link add br%d type bridge stp_state 0" % vni)
        pe.cmd_raises("ip link set br%d type bridge mcast_snooping 0" % vni)
        pe.cmd_raises("ip link set br%d addrgenmode none" % vni)
        pe.cmd_raises("ip link set br%d address %s" % (vni, mac))
        pe.cmd_raises("ip link set br%d master red up" % vni)
        pe.cmd_raises(
            "ip link add vx%d type vxlan id %d dstport 4789 local %s dev %s-eth0 "
            "nolearning" % (vni, vni, source, pe.name)
        )
        pe.cmd_raises("ip link set vx%d master br%d addrgenmode none" % (vni, vni))
        pe.cmd_raises("bridge link set dev vx%d learning off" % vni)
        pe.cmd_raises("ip link set vx%d up" % vni)
    if pe.name == "pe1":
        pe.cmd_raises("ip link set acc100 master br100 up")
    pe.cmd_raises("ip addr add 172.16.100.%d/24 dev br100" % (number + 1))
    pe.cmd_raises("ip link add link br100 name gw100 type macvlan mode private")
    pe.cmd_raises("ip link set gw100 address %s addrgenmode none" % GATEWAY_MAC)
    pe.cmd_raises("ip link set gw100 master red up")
    pe.cmd_raises("ip addr add %s/32 dev gw100" % GATEWAY)
    pe.cmd_raises("ip link add own type dummy")
    pe.cmd_raises("ip link set own master red up")
    pe.cmd_raises("ip addr add %s/32 dev own" % NETWORK[pe.name])


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    if required_linux_kernel_version("5.15") is not True:
        pytest.skip("Linux kernel >= 5.15 is required")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    h1 = tgen.gears["h1"]
    h1.cmd_raises("ip link set h1-eth0 address %s" % HOST_MAC)
    h1.cmd_raises("ip route replace default via " + GATEWAY)
    for name in PES:
        pe = tgen.gears[name]
        for vrf, table in (("underlay", 1001), ("red", 1002)):
            pe.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
            pe.cmd_raises("ip link set %s up" % vrf)
        pe.cmd_raises("ip link set %s-eth0 master underlay" % name)
        pe.cmd_raises("sysctl -w net.ipv4.ip_forward=1")
        pe.load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.gears["pe2"].cmd_raises("nft -f -", stdin=COUNTERS)
    tgen.start_router()
    for name in PES:
        _overlay(tgen.gears[name])


def teardown_module(_mod):
    get_topogen().stop_topology()


def _gears():
    "pe1, pe2 and h1"
    tgen = get_topogen()
    return [tgen.gears[name] for name in ("pe1", "pe2", "h1")]


def _show(pe, command):
    "The JSON object pe answers command with, empty if it has none"
    out = pe.vtysh_cmd(command + " json")
    assert "Unknown command" not in out, out
    shown = json.loads(out) if out.strip() else {}
    return shown if isinstance(shown, dict) else {}


def _expect(func, want, what, count=60):
    ok, got = topotest.run_and_expect(func, want, count=count, wait=1)
    assert ok, "%s: %s, not %s" % (what, got, want)


def _pairs(pe2, kind, *texts):
    """The next hops and router MACs of pe2's paths from pe1 of the routes of
    type kind whose prefix has all of texts. None for no router MAC"""
    found = set()
    for table in _show(pe2, "show bgp l2vpn evpn route").values():
        if not isinstance(table, dict):
            continue
        for prefix, entry in table.items():
            if not prefix.startswith("[%d]:" % kind):
                continue
            if not all(text in prefix for text in texts):
                continue
            for path in entry["paths"]:
                for one in path if isinstance(path, list) else [path]:
                    hops = [hop["ip"] for hop in one["nexthops"]]
                    if not one.get("valid") or "10.0.0.2" in hops:
                        continue
                    words = one.get("extendedCommunity", {}).get("string", "").split()
                    macs = [w[5:] for w in words if w.startswith("Rmac:")]
                    found.add((hops[0], macs[0] if macs else None))
    return sorted(found, key=str)


# the routes of pe1 that name a router MAC, by what they are for
ROUTES = {
    "network": (5, NETWORK["pe1"]),
    "subnet": (5, SUBNET),
    "svi": (2, "[%s]" % SVI_IP),
    "host": (2, HOST_MAC, "[%s]" % HOST),
}


def _announced(pe2):
    return {name: _pairs(pe2, *route) for name, route in ROUTES.items()}


def _announces(what, **pairs):
    pe2 = _gears()[1]
    want = {name: [pairs[name]] for name in ROUTES}
    _expect(functools.partial(_announced, pe2), want, what)


def _shown_macs(pe):
    """The router MACs that pe's bgpd shows for red's L3VNI and for bd100, each with
    the other address that has it, and those zebra has from the endpoints"""
    vnis = [_show(pe, "show bgp l2vpn evpn vni %d" % vni) for vni in (500, 100)]
    zebra = {
        entry["vni"]: entry.get("endpoint", {}).get("routerMac")
        for entry in _show(pe, "show evpn domain")["instances"]
        if entry.get("vni") in (500, 100)
    }
    return [(vni["rmac"], vni.get("rmacAlsoAt")) for vni in vnis], zebra


def _red_route(pe, prefix):
    "The next hops of pe's EVPN route of prefix in the VRF red"
    routes = _show(pe, "show ip route vrf red %s/32" % prefix).get(prefix + "/32", [])
    return sorted(
        {
            hop.get("ip")
            for route in routes
            if route.get("installed") and route.get("protocol") == "bgp"
            for hop in route["nexthops"]
        }
    )


def _imported(pe2):
    return _red_route(pe2, NETWORK["pe1"]), _red_route(pe2, HOST)


IMPORTED = ([TENANT], [BRIDGE])


def _vteps(pe2, mac):
    "The VTEPs the kernel of pe2 has for a router MAC"
    rows = json.loads(pe2.cmd_raises("bridge -j fdb show dev vx500") or "[]")
    return sorted(row["dst"] for row in rows if row["mac"] == mac and row.get("dst"))


def _pings(pe2, address, count=1):
    "Whether red's own address at pe2 gets every answer, over the L3VNI"
    out = pe2.run(
        "ip vrf exec red ping -c %d -i 0.2 -W 1 -I %s %s"
        % (count, NETWORK["pe2"], address)
    )
    return " 0% packet loss" in out


def _reached(pe2):
    return _pings(pe2, NETWORK["pe1"]), _pings(pe2, HOST)


def _outer(pe2, address):
    "The outer destinations of five routed packets to address, with their count"
    pe2.cmd_raises("nft reset counters table inet outer")
    assert _pings(pe2, address, 5), "%s does not answer" % address
    out = json.loads(pe2.cmd_raises("nft -j list counters table inet outer"))
    counts = {
        "10.0.0." + o["counter"]["name"][2:]: o["counter"]["packets"]
        for o in out["nftables"]
        if "counter" in o
    }
    return {address: count for address, count in counts.items() if count}


UNIQUE = {name: (TENANT, RMAC["pe1"]) for name in ("network", "subnet")}
UNIQUE.update({name: (BRIDGE, RMAC["pe1"]) for name in ("svi", "host")})


def _expect_unique(what):
    "pe1 without an anycast router MAC, and all of it reached"
    pe2, h1 = _gears()[1:]
    h1.run("ping -c 1 -W 1 " + GATEWAY)
    _announces(what, **UNIQUE)
    _expect(functools.partial(_imported, pe2), IMPORTED, what)
    _expect(functools.partial(_reached, pe2), (True, True), what)


@contextlib.contextmanager
def _anycast():
    """pe1's router MAC is an anycast one: red's prefixes and the SVI's address
    have the router ID and the SVI's MAC, the host has the anycast one"""
    pe1, pe2 = _gears()[:2]
    _expect_unique("before the anycast router MAC")
    pe1.cmd_raises("ip link add link br500 name vrr500 type macvlan mode private")
    pe1.cmd_raises("ip link set vrr500 address %s addrgenmode none" % ANYCAST_RMAC)
    pe1.cmd_raises("ip link set vrr500 master red up")
    try:
        own = (ROUTER_ID, RMAC["pe1"])
        _announces(
            "with an anycast router MAC",
            network=own,
            subnet=own,
            svi=own,
            host=(BRIDGE, ANYCAST_RMAC),
        )
        _expect(functools.partial(_reached, pe2), (True, True), "anycast")
        yield
    finally:
        pe1.cmd_raises("ip link del vrr500")
        _expect_unique("after the anycast router MAC")


@contextlib.contextmanager
def _address_lost(pe1, address):
    "Tunnel packets to address are lost on the way, the route to it stays"
    rule = "INPUT -d %s -p udp --dport 4789 -j DROP" % address
    pe1.cmd_raises("iptables -I " + rule)
    try:
        yield
    finally:
        pe1.cmd_raises("iptables -D " + rule)


def test_configuration_loads():
    for pe in _gears()[:2]:
        config_loads_ok(pe)


def test_routes_with_a_router_mac():
    """Those of the tenant and the MAC/IP routes with an address have it, each
    beside the address of its own instance's device. The subnet of bd100 is
    red's and has red's address. The others have none"""
    pe2 = _gears()[1]
    _expect_unique("the tenant's routes")
    assert _pairs(pe2, 2, "[%s]" % HOST_MAC, "[%s]" % HOST) == [UNIQUE["host"]]
    _expect(
        functools.partial(_pairs, pe2, 3, "[%s]" % BRIDGE),
        [(BRIDGE, None)],
        "the multicast route",
    )


def test_two_addresses_with_one_router_mac():
    """The peer has one VTEP for the MAC: routed packets go to one address,
    whatever the next hop says, and are lost with it"""
    pe1, pe2 = _gears()[:2]
    _expect_unique("one router MAC")
    assert _red_route(pe2, NETWORK["pe1"]) == [TENANT]
    assert _red_route(pe2, HOST) == [BRIDGE]
    vteps = _vteps(pe2, RMAC["pe1"])
    assert len(vteps) == 1 and vteps[0] in (TENANT, BRIDGE), vteps
    used = vteps[0]
    assert _outer(pe2, NETWORK["pe1"]) == {used: 5}
    assert _outer(pe2, HOST) == {used: 5}
    with _address_lost(pe1, used):
        assert _reached(pe2) == (False, False)
    with _address_lost(pe1, TENANT if used == BRIDGE else BRIDGE):
        assert _reached(pe2) == (True, True)
    macs = [(RMAC["pe1"], BRIDGE), (RMAC["pe1"], TENANT)]
    assert _shown_macs(pe1) == (macs, {500: None, 100: None})


def test_two_addresses_with_a_router_mac_each():
    "Routed packets go to the next hop of their route, and only its loss counts"
    pe1, pe2 = _gears()[:2]
    with _anycast():
        assert _vteps(pe2, RMAC["pe1"]) == [ROUTER_ID]
        assert _vteps(pe2, ANYCAST_RMAC) == [BRIDGE]
        assert _outer(pe2, NETWORK["pe1"]) == {ROUTER_ID: 5}
        assert _outer(pe2, HOST) == {BRIDGE: 5}
        with _address_lost(pe1, ROUTER_ID):
            assert _reached(pe2) == (False, True)
        with _address_lost(pe1, BRIDGE):
            assert _reached(pe2) == (True, False)


def test_primary_pair_moves_as_one():
    """An address alone goes with the SVI's MAC, a written MAC with the written
    address, in red's prefixes and in the SVI's MAC/IP route alike. The
    host's route never has it. Not advertised, each is as its device says"""
    pe1 = _gears()[0]
    host = (BRIDGE, ANYCAST_RMAC)

    def primary(leaves):
        edits_ok(
            pe1,
            [("replace", PRIMARY_IP, {"frr-services:advertise-primary-ip": leaves})],
        )

    with _anycast():
        try:
            for leaves, pair in (
                ({"address": WRITTEN}, (WRITTEN, RMAC["pe1"])),
                ({"address": WRITTEN, "mac": WRITTEN_RMAC}, (WRITTEN, WRITTEN_RMAC)),
                ({"advertise": "enable"}, (ROUTER_ID, RMAC["pe1"])),
            ):
                primary(leaves)
                _announces(str(leaves), network=pair, subnet=pair, svi=pair, host=host)
            primary({"advertise": "disable"})
            _announces(
                "not advertised",
                network=(TENANT, ANYCAST_RMAC),
                subnet=(TENANT, ANYCAST_RMAC),
                svi=host,
                host=host,
            )
        finally:
            edits_ok(pe1, [("remove", PRIMARY_IP, None)])


def test_new_mac_of_the_svi():
    "Every route of the tenant has it, and the peer forgets the old one"
    pe1, pe2 = _gears()[:2]
    _expect_unique("the old MAC")
    try:
        pe1.cmd_raises("ip link set br500 address " + NEW_RMAC)
        want = {name: (pair[0], NEW_RMAC) for name, pair in UNIQUE.items()}
        _announces("the new MAC", **want)
        _expect(functools.partial(_reached, pe2), (True, True), "the new MAC")
        _expect(functools.partial(_vteps, pe2, RMAC["pe1"]), [], "the old MAC")
    finally:
        pe1.cmd_raises("ip link set br500 address " + RMAC["pe1"])
        _expect_unique("the old MAC again")


def _endpoint_edits(endpoints, users):
    """The edits that write endpoints, a name to its address and router MAC, and
    let users name one"""
    entries = [
        {"name": name, "source-address": address, "router-mac": mac}
        for name, (address, mac) in endpoints.items()
    ]
    domain = {"name": "dc", "transport": {"vxlan": {"endpoint": entries}}}
    edits = []
    if entries:
        data = {"frr-services:services": {"domain": [domain]}}
        edits.append(("merge", SERVICES, data))
    for user, name in users.items():
        data = {"frr-services:domain": [{"name": "dc", "endpoint": name}]}
        edits.append(("merge", USERS[user], data))
    return edits


@contextlib.contextmanager
def _endpoints(pe, endpoints, users):
    "pe has the endpoints inside, and none afterwards"
    _expect_unique("without endpoints")
    try:
        edits_ok(pe, _endpoint_edits(endpoints, users))
        yield
    finally:
        edits_ok(
            pe,
            [("remove", path + "/endpoint", None) for path in USERS.values()]
            + [("remove", ENDPOINT % name, None) for name in endpoints],
        )
        _expect_unique("without endpoints again")


@contextlib.contextmanager
def _two_endpoints():
    """pe1 has an endpoint with a router MAC for red, that of its SVI, and one for
    bd100, that of a macvlan on the SVI. The primary pair is not advertised"""
    pe1 = _gears()[0]
    pe1.cmd_raises("ip link add link br500 name vrr500 type macvlan mode private")
    pe1.cmd_raises("ip link set vrr500 address %s addrgenmode none" % ANYCAST_RMAC)
    pe1.cmd_raises("ip link set vrr500 master red up")
    endpoints = {"red": (TENANT, RMAC["pe1"]), "bd": (BRIDGE, ANYCAST_RMAC)}
    disable = {"frr-services:advertise-primary-ip": {"advertise": "disable"}}
    try:
        edits_ok(pe1, [("replace", PRIMARY_IP, disable)])
        edits_ok(pe1, _endpoint_edits(endpoints, {"red": "red", "bd100": "bd"}))
        yield pe1
    finally:
        pe1.cmd_raises("ip link del vrr500")
        edits_ok(
            pe1,
            [("remove", path + "/endpoint", None) for path in USERS.values()]
            + [("remove", ENDPOINT % name, None) for name in endpoints]
            + [("remove", PRIMARY_IP, None)],
        )
        _expect_unique("without endpoints again")


BY_ENDPOINT = {name: (TENANT, RMAC["pe1"]) for name in ("network", "subnet")}
BY_ENDPOINT.update({name: (BRIDGE, ANYCAST_RMAC) for name in ("svi", "host")})


def test_endpoints_with_a_router_mac_each():
    """Each route has the MAC that is written beside its address, and the peer
    keeps the two paths apart, whichever of them is lost"""
    pe2 = _gears()[1]
    with _two_endpoints() as pe1:
        _announces("two endpoints", **BY_ENDPOINT)
        _expect(functools.partial(_vteps, pe2, RMAC["pe1"]), [TENANT], "red's MAC")
        _expect(functools.partial(_vteps, pe2, ANYCAST_RMAC), [BRIDGE], "bd100's MAC")
        _expect(functools.partial(_reached, pe2), (True, True), "two endpoints")
        assert _outer(pe2, NETWORK["pe1"]) == {TENANT: 5}
        assert _outer(pe2, HOST) == {BRIDGE: 5}
        macs = [(RMAC["pe1"], None), (ANYCAST_RMAC, None)]
        written = {500: RMAC["pe1"], 100: ANYCAST_RMAC}
        assert _shown_macs(pe1) == (macs, written)
        with _address_lost(pe1, TENANT):
            assert _reached(pe2) == (False, True)
        with _address_lost(pe1, BRIDGE):
            assert _reached(pe2) == (True, False)


def test_router_mac_of_one_endpoint_is_edited():
    """The routes with its address have the new one, the others stay. With auto
    they have what red's devices say"""
    with _two_endpoints() as pe1:
        _announces("two endpoints", **BY_ENDPOINT)
        for mac, shown in ((WRITTEN_RMAC, WRITTEN_RMAC), ("auto", ANYCAST_RMAC)):
            edits_ok(pe1, _endpoint_edits({"bd": (BRIDGE, mac)}, {}))
            pair = (BRIDGE, shown)
            _announces("bd100's: " + mac, **dict(BY_ENDPOINT, svi=pair, host=pair))
        edits_ok(pe1, _endpoint_edits({"red": (TENANT, WRITTEN_RMAC)}, {}))
        pair = (TENANT, WRITTEN_RMAC)
        red = {"network": pair, "subnet": pair}
        want = dict(BY_ENDPOINT, **red)
        _announces("red's: " + WRITTEN_RMAC, **want)


@pytest.mark.parametrize(
    "pairs, message",
    [
        (((TENANT, OTHER_MAC), (BRIDGE, OTHER_MAC)), "at two addresses"),
        (((TENANT, OTHER_MAC), (TENANT, WRITTEN_RMAC)), "with two router MACs"),
    ],
)
def test_router_mac_and_address_are_one_pair(pairs, message):
    "Nobody uses the two endpoints, and the commit is refused all the same"
    endpoints = dict(zip(("a", "b"), pairs))
    edits_refused(_gears()[0], _endpoint_edits(endpoints, {}), message, [SERVICES])


@pytest.mark.parametrize("daemon", ["zebra", "bgpd"])
def test_router_macs_after_a_restart(daemon):
    "The routes are the same behind it"
    tgen = get_topogen()
    with _two_endpoints():
        _announces("two endpoints", **BY_ENDPOINT)
        kill_router_daemons(tgen, "pe1", [daemon], save_config=False)
        start_router_daemons(tgen, "pe1", [daemon])
        _announces("after the restart of " + daemon, **BY_ENDPOINT)


def test_primary_pair_beside_an_endpoint():
    """The primary pair stands beside its own address. Where that is the endpoint's,
    the endpoint's MAC does"""
    pe1 = _gears()[0]
    host = (BRIDGE, WRITTEN_RMAC)
    endpoints = {"red": (TENANT, NEW_RMAC), "bd": (BRIDGE, WRITTEN_RMAC)}
    with _anycast():
        edits = _endpoint_edits(endpoints, {"red": "red", "bd100": "bd"})
        try:
            edits_ok(pe1, edits)
            pair = (ROUTER_ID, RMAC["pe1"])
            _announces("its own", network=pair, subnet=pair, svi=pair, host=host)
            data = {"frr-services:advertise-primary-ip": {"address": TENANT}}
            edits_ok(pe1, [("replace", PRIMARY_IP, data)])
            pair = (TENANT, NEW_RMAC)
            _announces("red's address", network=pair, subnet=pair, svi=pair, host=host)
        finally:
            edits_ok(
                pe1,
                [("remove", path + "/endpoint", None) for path in USERS.values()]
                + [("remove", ENDPOINT % name, None) for name in endpoints]
                + [("remove", PRIMARY_IP, None)],
            )


@contextlib.contextmanager
def _own_mac(vrf=None, state="up"):
    "A device of pe2 has pe1's router MAC: nothing of pe1 is in pe2's red"
    pe2 = _gears()[1]
    _expect_unique("before pe2 has the MAC")
    pe2.cmd_raises("ip link add twin address %s type dummy" % RMAC["pe1"])
    if vrf:
        pe2.cmd_raises("ip link set twin master " + vrf)
    pe2.cmd_raises("ip link set twin " + state)
    try:
        _expect(functools.partial(_imported, pe2), ([], []), "pe2 has the MAC itself")
        yield pe2
    finally:
        # a MAC that bgpd did not let go of leaves with a device of that name
        for name in ("twin", "twin2"):
            pe2.run("ip link del " + name)
            pe2.cmd_raises("ip link add %s address %s type dummy" % (name, RMAC["pe1"]))
            pe2.cmd_raises("ip link set %s up" % name)
            pe2.cmd_raises("ip link del " + name)
        _expect_unique("the device is gone and forgotten")


@pytest.mark.parametrize("vrf, state", [("red", "up"), (None, "up"), (None, "down")])
def test_route_with_a_mac_of_this_node(vrf, state):
    "In any VRF and in any state. The routes are back when the device is gone"
    with _own_mac(vrf, state) as pe2:
        pe2.cmd_raises("ip link del twin")
        _expect(functools.partial(_imported, pe2), IMPORTED, "the device is gone")


@pytest.mark.parametrize("state", ["up", "down"])
def test_device_gives_the_mac_up(state):
    """The device gets another MAC and stays, or is deleted right after: this
    node has the first one no longer"""
    with _own_mac(state=state) as pe2:
        pe2.cmd_raises("ip link set twin address " + OTHER_MAC)
        _expect(functools.partial(_imported, pe2), IMPORTED, "another MAC")


@pytest.mark.parametrize("state", ["up", "down"])
def test_device_with_a_new_mac_is_deleted(state):
    "Both at once, as a script does it: nothing of the device is left"
    with _own_mac(state=state) as pe2:
        pe2.cmd_raises(
            "ip -batch -", stdin="link set twin address %s\nlink del twin\n" % OTHER_MAC
        )
        _expect(functools.partial(_imported, pe2), IMPORTED, "the device is gone")


def test_device_is_renamed_and_deleted():
    "The MAC goes with the device, whatever its name was"
    with _own_mac(state="down") as pe2:
        pe2.cmd_raises("ip link set twin name twin2")
        pe2.cmd_raises("ip link del twin2")
        _expect(functools.partial(_imported, pe2), IMPORTED, "the device is gone")


def test_written_primary_mac_is_no_mac_of_this_node():
    """pe2 has pe1's router MAC written as its own primary one, on no device, and
    none of its routes has the pair: pe1's routes stay in pe2's red"""
    pe2 = _gears()[1]
    _expect_unique("before the edit")
    leaves = {"address": "10.0.0.2", "mac": RMAC["pe1"]}
    data = {"frr-services:advertise-primary-ip": leaves}
    try:
        edits_ok(pe2, [("replace", PRIMARY_IP, data)])
        # the next edit makes sure that bgpd has handled this one
        edits_ok(pe2, [("remove", PRIMARY_IP + "/mac", None)])
        edits_ok(pe2, [("replace", PRIMARY_IP, data)])
        assert _imported(pe2) == IMPORTED
        assert _reached(pe2) == (True, True)
    finally:
        edits_ok(pe2, [("remove", PRIMARY_IP, None)])
    _expect_unique("after the edit")


@pytest.mark.parametrize("user", ["red", "bd100"])
def test_written_router_mac_of_this_node(user):
    """pe2 has pe1's router MAC written on an endpoint: pe1's routes stay out of
    red exactly while an instance of pe2 uses that endpoint with that MAC"""
    pe2 = _gears()[1]
    imported = functools.partial(_imported, pe2)
    own = {"own": ("10.0.0.2", RMAC["pe1"])}
    with _endpoints(pe2, own, {}):
        # what bgpd is told behind this edit comes behind what it is told of it
        edits_ok(pe2, _endpoint_edits({}, {user: "own"}))
        _expect(imported, ([], []), "the endpoint is used")
        edits_ok(pe2, _endpoint_edits({"own": ("10.0.0.2", OTHER_MAC)}, {}))
        _expect(imported, IMPORTED, "another MAC")
        edits_ok(pe2, _endpoint_edits(own, {}))
        _expect(imported, ([], []), "the MAC again")
        edits_ok(pe2, [("remove", USERS[user] + "/endpoint", None)])
        _expect(imported, IMPORTED, "nobody uses the endpoint")


def _vni_state(pe, vni):
    shown = _show(pe, "show bgp l2vpn evpn vni %d" % vni)
    return shown.get("inKernel"), shown.get("ipVrf")


def test_router_mac_of_a_bridge_domain_without_a_tenant():
    """pe2's bd200 has pe1's router MAC on its endpoint. Its routes have a router MAC
    while it is red's, and none as a layer 2 one: pe1's routes are back in red then"""
    pe2 = _gears()[1]
    imported = functools.partial(_imported, pe2)
    path = SERVICES + "/vpls[name='bd200']"
    domain = {"name": "dc", "endpoint": "own", "evpn": {"vni": 200}}
    vpls = {"name": "bd200", "vrf": "red", "domain": [domain]}
    own = {"own": ("10.0.0.2", RMAC["pe1"])}
    pe2.cmd_raises("ip link add br200 type bridge stp_state 0")
    pe2.cmd_raises("ip link set br200 addrgenmode none")
    pe2.cmd_raises("ip link set br200 master red up")
    pe2.cmd_raises(
        "ip link add vx200 type vxlan id 200 dstport 4789 local 10.0.0.2 dev pe2-eth0 "
        "nolearning"
    )
    pe2.cmd_raises("ip link set vx200 master br200 addrgenmode none")
    pe2.cmd_raises("ip link set vx200 up")
    state = functools.partial(_vni_state, pe2, 200)
    with _endpoints(pe2, own, {}):
        try:
            data = {"frr-services:services": {"vpls": [vpls]}}
            edits_ok(pe2, [("merge", SERVICES, data)])
            _expect(state, ("True", "red"), "bd200 is red's")
            _expect(imported, ([], []), "routes of bd200 have the MAC")
            # without a tenant its device belongs into no tenant's VRF
            pe2.cmd_raises("ip link set br200 nomaster")
            edits_ok(pe2, [("remove", path + "/vrf", None)])
            _expect(state, ("True", ""), "bd200 is layer 2 only")
            _expect(imported, IMPORTED, "no route of bd200 has a router MAC")
        finally:
            edits_ok(pe2, [("remove", path, None)])
            pe2.cmd_raises("ip link del vx200")
            pe2.cmd_raises("ip link del br200")


def test_primary_mac_that_routes_have():
    """pe2 has pe1's router MAC written as its own primary one, and a macvlan on
    red's SVI, so that its routes have the pair"""
    pe2 = _gears()[1]
    imported = functools.partial(_imported, pe2)
    leaves = {"address": "10.0.0.2", "mac": RMAC["pe1"]}
    data = {"frr-services:advertise-primary-ip": leaves}
    _expect_unique("before the edit")
    pe2.cmd_raises("ip link add link br500 name vrr500 type macvlan mode private")
    pe2.cmd_raises("ip link set vrr500 address %s addrgenmode none" % ANYCAST_RMAC)
    pe2.cmd_raises("ip link set vrr500 master red up")
    try:
        edits_ok(pe2, [("replace", PRIMARY_IP, data)])
        _expect(imported, ([], []), "pe2's routes have the MAC")
        pe2.cmd_raises("ip link del vrr500")
        _expect(imported, IMPORTED, "no route has the primary pair")
    finally:
        pe2.run("ip link del vrr500")
        edits_ok(pe2, [("remove", PRIMARY_IP, None)])
    _expect_unique("after the edit")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
