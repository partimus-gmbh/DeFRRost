#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a node announces for a VNI is what its VXLAN device is, and what an
EVPN instance loses while its one device may not be used.

pe1 and pe2 share a segment in the VRF underlay, which the domain dc names
as its underlay. Both have the bridge domain bd100 of the tenant red, with a
gateway, and red's L3VNI 500, each on a VXLAN device of its own. At pe1 the
device of 100 has another source address than that of 500. A single VXLAN
device with a third one carries 300 and 301. h1 is behind pe1's bd100, h2
behind pe2's.

- Every route has the address of its instance's device, and the peer has one
  VTEP for a router MAC that comes from two addresses.
- A device with another UDP port than its peers', without a source address or
  with one that no interface has serves and is announced. The hosts are cut
  off, and nothing but the device's own data says why.
- A device whose link is in another namespace carries its VNI but is never
  used. In its place it stands for every device zebra has to refuse: what
  the bridge domain, the L3VNI, the gateway and the peer lose with it, what
  they get back, and a zebra that starts while it is there.
- A bridge domain that is declared and has no instance stands in the show of
  the domain with the reason, and zebra has no such VNI.
- An endpoint in the configuration, that of the domain for all or one that the
  instance names, lets an instance serve only on a device with its address and
  port. With another one it is down and says why, whether the commit, the
  device or a start of zebra brought them apart, and it is back when they agree.
- An address that cannot be a VTEP is refused in the configuration, and so is
  a reference to an endpoint that is not there.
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
from lib.common_config import required_linux_kernel_version
from lib.mgmt_edit import config_loads_ok, edits_ok, edits_refused
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

PES = ("pe1", "pe2")
HOST_MAC = {"h1": "00:00:5e:00:53:01", "h2": "00:00:5e:00:53:02"}
HOST_IP = {"h1": "172.16.100.11", "h2": "172.16.100.12"}
GATEWAY = "172.16.100.1"
GATEWAY_MAC = "00:00:5e:00:01:01"
RMAC = {"pe1": "00:00:5e:00:53:51", "pe2": "00:00:5e:00:53:52"}
# the address of no interface
ROUTER_ID = {"pe1": "10.255.0.1", "pe2": "10.255.0.2"}
SOURCE = {100: "10.0.0.11", 300: "10.0.0.12", 301: "10.0.0.12", 500: "10.0.0.1"}
NETWORK = {"pe1": "10.100.1.1", "pe2": "10.100.2.1"}
SERVICES = "/frr-services:services"
PRIMARY_IP = (
    "/frr-vrf:vrf[name='red']/frr-services:l3vpn/domain[name='dc']"
    "/evpn/advertise-primary-ip"
)
TENANT = "/frr-vrf:vrf[name='red']/frr-services:l3vpn"
ENDPOINT = SERVICES + "/domain[name='dc']/transport/vxlan/endpoint[name='%s']"
# where an instance names its endpoint
NAMES = {
    100: SERVICES + "/vpls[name='bd100']/domain[name='dc']",
    500: TENANT + "/domain[name='dc']",
}
# rows of an earlier zebra: a host behind a VTEP that no route names
OLD_MAC = "00:00:5e:00:53:99"
OLD_VTEP = "10.0.0.99"
ZERO_MAC = "00:00:00:00:00:00"


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in PES:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name], nodeif="%s-eth0" % name)
    for host, pe in (("h1", "pe1"), ("h2", "pe2")):
        tgen.add_host(host, HOST_IP[host] + "/24", "via " + GATEWAY)
        tgen.add_link(tgen.gears[host], tgen.gears[pe], "%s-eth0" % host, "acc100")


def _source(pe, vni):
    return SOURCE[vni] if pe.name == "pe1" else "10.0.0.2"


def _attach(pe, name, vni):
    pe.cmd_raises("ip link set %s master br%d addrgenmode none" % (name, vni))
    pe.cmd_raises("bridge link set dev %s learning off" % name)
    pe.cmd_raises("ip link set %s up" % name)


def _vxlan(pe, vni, name=None, data=None):
    "The VXLAN device of vni in br<vni>, with the port and the source in data"
    name = name or "vx%d" % vni
    if data is None:
        data = "dstport 4789 local %s" % _source(pe, vni)
    pe.cmd_raises(
        "ip link add %s type vxlan id %d %s dev %s-eth0 nolearning"
        % (name, vni, data, pe.name)
    )
    _attach(pe, name, vni)


def _overlay(pe):
    number = int(pe.name[2:])
    for vni in (100, 500):
        pe.cmd_raises("ip link add br%d type bridge stp_state 0" % vni)
        pe.cmd_raises("ip link set br%d type bridge mcast_snooping 0" % vni)
        pe.cmd_raises("ip link set br%d addrgenmode none" % vni)
        # one of its own, or the bridge takes a port's: another one with each device
        mac = RMAC[pe.name] if vni == 500 else "00:00:5e:00:53:6%d" % number
        pe.cmd_raises("ip link set br%d address %s" % (vni, mac))
        pe.cmd_raises("ip link set br%d master red up" % vni)
        _vxlan(pe, vni)
    pe.cmd_raises("ip link set acc100 master br100 up")
    pe.cmd_raises("ip addr add 172.16.100.%d/24 dev br100" % (number + 1))
    pe.cmd_raises("ip link add link br100 name gw100 type macvlan mode private")
    pe.cmd_raises("ip link set gw100 address %s addrgenmode none" % GATEWAY_MAC)
    pe.cmd_raises("ip link set gw100 master red up")
    pe.cmd_raises("ip addr add %s/32 dev gw100" % GATEWAY)
    pe.cmd_raises("ip link add own type dummy")
    pe.cmd_raises("ip link set own master red up")
    pe.cmd_raises("ip addr add %s/32 dev own" % NETWORK[pe.name])
    # the single device, on a port of its own: the kernel shares none
    # between it and a device for one VNI
    pe.cmd_raises("ip link add brs type bridge stp_state 0 vlan_filtering 1")
    pe.cmd_raises("ip link set brs addrgenmode none up")
    pe.cmd_raises(
        "ip link add svd type vxlan dstport 4790 local %s dev %s-eth0 "
        "nolearning external" % (_source(pe, 300), pe.name)
    )
    pe.cmd_raises("ip link set svd master brs addrgenmode none")
    pe.cmd_raises("bridge link set dev svd vlan_tunnel on learning off")
    pe.cmd_raises("bridge vlan del vid 1 dev svd")
    for vni in (300, 301):
        vid = vni - 270
        pe.cmd_raises("bridge vlan add vid %d dev svd" % vid)
        pe.cmd_raises("bridge vlan add vid %d dev svd tunnel_info id %d" % (vid, vni))
        pe.cmd_raises("bridge vlan add vid %d dev brs self" % vid)
    pe.cmd_raises("ip link set svd up")


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    if required_linux_kernel_version("5.15") is not True:
        pytest.skip("Linux kernel >= 5.15 is required")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for host, mac in HOST_MAC.items():
        gear = tgen.gears[host]
        gear.cmd_raises("ip link set %s-eth0 address %s" % (host, mac))
        gear.cmd_raises("ip route replace default via " + GATEWAY)
    for name in PES:
        pe = tgen.gears[name]
        for vrf, table in (("underlay", 1001), ("red", 1002)):
            pe.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
            pe.cmd_raises("ip link set %s up" % vrf)
        pe.cmd_raises("ip link set %s-eth0 master underlay" % name)
        pe.cmd_raises("sysctl -w net.ipv4.ip_forward=1")
        pe.load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()
    for name in PES:
        _overlay(tgen.gears[name])


def teardown_module(_mod):
    get_topogen().stop_topology()


def _gears():
    "pe1, pe2, h1 and h2"
    tgen = get_topogen()
    return [tgen.gears[name] for name in ("pe1", "pe2", "h1", "h2")]


def _show(pe, command):
    "The JSON object pe answers command with, empty if it has none"
    out = pe.vtysh_cmd(command + " json")
    assert "Unknown command" not in out, out
    shown = json.loads(out) if out.strip() else {}
    return shown if isinstance(shown, dict) else {}


def _expect(func, want, what, count=60):
    ok, got = topotest.run_and_expect(func, want, count=count, wait=1)
    assert ok, "%s: %s, not %s" % (what, got, want)


def _vni(pe, vni, *keys):
    shown = _show(pe, "show evpn vni %d" % vni)
    return tuple(shown.get(key) for key in keys)


def _declared(pe, vni):
    "The state and the reason of the declared VNI in the show of the domain"
    shown = _show(pe, "show evpn domain").get("instances", [])
    return [(i.get("state"), i.get("reason")) for i in shown if i.get("vni") == vni]


def _paths(pe, kind, text):
    "pe's EVPN paths of the routes of type kind whose prefix has text"
    found = []
    for table in _show(pe, "show bgp l2vpn evpn route").values():
        if not isinstance(table, dict):
            continue
        for prefix, entry in table.items():
            if prefix.startswith("[%d]:" % kind) and text in prefix:
                for path in entry["paths"]:
                    found += path if isinstance(path, list) else [path]
    return found


def _next_hops(pe, kind, text):
    return sorted({h["ip"] for p in _paths(pe, kind, text) for h in p["nexthops"]})


def _labels(pe, mac):
    "The number of labels and the router MACs of pe's MAC/IP routes of mac"
    return sorted(
        {
            (
                "Rmac:" in p.get("extendedCommunity", {}).get("string", ""),
                "RT:65000:500" in p.get("extendedCommunity", {}).get("string", ""),
            )
            for p in _paths(pe, 2, mac)
            if p.get("ip")
        }
    )


def _red_route(pe, prefix):
    "The next hops of pe's route of prefix in the VRF red"
    routes = _show(pe, "show ip route vrf red %s/32" % prefix).get(prefix + "/32", [])
    return sorted(
        {
            hop.get("ip")
            for route in routes
            if route.get("installed")
            for hop in route["nexthops"]
        }
    )


def _pings(host, address, vrf=None):
    where = "ip vrf exec %s " % vrf if vrf else ""
    out = host.run("%sping -c 1 -W 1 %s" % (where, address))
    return " 0% packet loss" in out


def _tenant_pings(pe1):
    "From red's own address at pe1, whatever bd100 does"
    return _pings(pe1, "-I %s %s" % (NETWORK["pe1"], NETWORK["pe2"]), "red")


def _fdb(pe, device, mac):
    rows = json.loads(pe.cmd_raises("bridge -j fdb show dev " + device) or "[]")
    return [row for row in rows if row.get("mac") == mac]


def _device(pe, name):
    "What zebra's record of the device name says"
    for device in _show(pe, "show evpn device").get("devices", []):
        if device.get("name") == name:
            return device
    return {}


def _gateway(pe):
    "The state of the SVI of bd100 and of its anycast set"
    path = SERVICES + "/vpls[name='bd100']/irb"
    out = pe.vtysh_cmd("show mgmt get-data %s with-config json" % path)
    irb = json.loads(out)["frr-services:services"]["vpls"][0]["irb"]
    return irb.get("svi-state"), irb["anycast"][0].get("advertise-state")


def _served(pe1, pe2, h1):
    "pe1's bd100 and L3VNI serve, pe2 has their routes, the hosts talk"
    return (
        _vni(pe1, 100, "vtepIp"),
        _vni(pe1, 500, "state", "localVtepIp"),
        _next_hops(pe2, 2, HOST_MAC["h1"]),
        _next_hops(pe2, 3, "[%s]" % SOURCE[100]),
        _next_hops(pe2, 5, NETWORK["pe1"]),
        _red_route(pe1, NETWORK["pe2"]),
        _pings(h1, HOST_IP["h2"]),
        _pings(h1, NETWORK["pe2"]),
        _tenant_pings(pe1),
    )


SERVED = (
    (SOURCE[100],),
    ("Up", SOURCE[500]),
    [SOURCE[100]],
    [SOURCE[100]],
    [SOURCE[500]],
    ["10.0.0.2"],
    True,
    True,
    True,
)


def _expect_served(what):
    pe1, pe2, h1, _ = _gears()
    _expect(functools.partial(_served, pe1, pe2, h1), SERVED, what)


@contextlib.contextmanager
def _replaced(vni, data=None):
    """pe1's device of vni made again with data, or as a device whose link is
    in pe2's namespace, and the right one put back afterwards. Its name"""
    pe1, pe2 = _gears()[:2]
    _expect_served("before pe1's device of %d is replaced" % vni)
    name = "vx%db" % vni
    pe1.cmd_raises("ip link del vx%d" % vni)
    try:
        if data is not None:
            _vxlan(pe1, vni, name, data)
        else:
            pe2.cmd_raises(
                "ip link add %s type vxlan id %d dstport 14789 local %s nolearning"
                % (name, vni, SOURCE[vni])
            )
            pe2.cmd_raises("ip link set %s netns %d" % (name, pe1.net.pid))
            _attach(pe1, name, vni)
        yield name
    finally:
        pe1.run("ip link del " + name)
        _vxlan(pe1, vni)
        _expect_served("after pe1's device of %d is as before" % vni)


def _endpoint_edits(endpoints, named=None):
    """The edits that write endpoints, a name to its address and port, and that
    let each VNI of named use one"""
    entries = [
        {"name": name, "source-address": address, "udp-port": port}
        for name, (address, port) in endpoints.items()
    ]
    domain = {"name": "dc", "transport": {"vxlan": {"endpoint": entries}}}
    edits = [("merge", SERVICES, {"frr-services:services": {"domain": [domain]}})]
    for vni, name in (named or {}).items():
        edits.append(
            (
                "merge",
                NAMES[vni],
                {"frr-services:domain": [{"name": "dc", "endpoint": name}]},
            )
        )
    return edits


@contextlib.contextmanager
def _endpoints(endpoints, named=None):
    "pe1 has the endpoints inside, none afterwards, and serves again"
    pe1 = _gears()[0]
    _expect_served("before pe1 has endpoints")
    try:
        edits_ok(pe1, _endpoint_edits(endpoints, named))
        yield pe1
    finally:
        edits_ok(
            pe1,
            [("remove", path + "/endpoint", None) for path in NAMES.values()]
            + [("remove", ENDPOINT % name, None) for name in ("a", "b", "default")],
        )
        _expect_served("after pe1 has no endpoint")
        shown = _show(pe1, "show evpn domain")["instances"]
        assert [entry for entry in shown if "endpoint" in entry] == []


def _route_of(pe2, vni):
    "The next hops pe2 has of a route that pe1 has with its instance of vni"
    if vni == 100:
        return _next_hops(pe2, 3, "[%s]" % SOURCE[100])
    return _next_hops(pe2, 5, NETWORK["pe1"])


def _expect_down(vni, reason):
    pe1, pe2 = _gears()[:2]
    _expect(
        lambda: (_vni(pe1, vni, "state", "downReason"), _route_of(pe2, vni)),
        (("Down", reason), []),
        "VNI %d with %s" % (vni, reason),
    )


def _expect_back(vni):
    _expect(
        functools.partial(_route_of, _gears()[1], vni),
        [SOURCE[vni]],
        "VNI %d serves again" % vni,
    )


def test_configuration_loads():
    for pe in _gears()[:2]:
        config_loads_ok(pe)


def test_each_instance_announces_its_device():
    """A bridge domain and its tenant at two addresses, two bridge domains on
    one device"""
    pe1, pe2 = _gears()[:2]
    _expect_served("bd100 and the L3VNI")
    for vni in (300, 301):
        _expect(
            functools.partial(_vni, pe1, vni, "vtepIp"), (SOURCE[vni],), "VNI %d" % vni
        )
    _expect(
        functools.partial(_next_hops, pe2, 3, "[%s]" % SOURCE[300]),
        [SOURCE[300]],
        "pe2's multicast routes of the single device",
    )


def test_peer_keeps_one_vtep_for_a_router_mac():
    """bd100's host and red's network come with one router MAC from two
    addresses: both are next hops in pe2's red, one is the VTEP of the MAC"""
    pe1, pe2 = _gears()[:2]
    _expect_served("bd100 and the L3VNI")
    _expect(
        functools.partial(_red_route, pe2, NETWORK["pe1"]), [SOURCE[500]], "network"
    )
    _expect(functools.partial(_red_route, pe2, HOST_IP["h1"]), [SOURCE[100]], "host")
    rows = [row for row in _fdb(pe2, "vx500", RMAC["pe1"]) if row.get("dst")]
    assert len(rows) == 1, rows
    assert rows[0]["dst"] in (SOURCE[100], SOURCE[500]), rows


@pytest.mark.parametrize(
    "data, record, announced",
    [
        ("local 10.0.0.11", ("10.0.0.11", 8472), "10.0.0.11"),
        ("dstport 4789", (None, 4789), ROUTER_ID["pe1"]),
        ("dstport 4789 local 10.9.9.9", ("10.9.9.9", 4789), "10.9.9.9"),
    ],
    ids=["port-unset", "no-source", "source-of-nobody"],
)
def test_instance_serves_on_any_device(data, record, announced):
    """Without an endpoint the device decides alone: the instance is told to
    the peer, the show has no complaint, and the hosts are cut off"""
    pe1, pe2, h1, _ = _gears()
    with _replaced(100, data) as name:
        _expect(
            functools.partial(_next_hops, pe2, 2, HOST_MAC["h1"]),
            [announced],
            "pe2's route of h1",
        )
        _expect(
            functools.partial(_next_hops, pe2, 3, "[%s]" % announced),
            [announced],
            "pe2's multicast route",
        )
        device = _device(pe1, name)
        assert (device.get("sourceAddress"), device.get("udpPort")) == record, device
        assert _vni(pe1, 100, "vxlanInterface", "downReason") == (name, None)
        _expect(lambda: _pings(h1, HOST_IP["h2"]), False, "h1 reaches h2", count=5)


def _bd100_gone(pe1, pe2, h1, h2):
    return (
        _vni(pe1, 100, "vtepIp"),
        _next_hops(pe2, 2, HOST_MAC["h1"]),
        _next_hops(pe2, 3, "[%s]" % SOURCE[100]),
        [r.get("dst") for r in _fdb(pe2, "vx100", ZERO_MAC)],
        _pings(h1, HOST_IP["h2"]),
        _gateway(pe1),
        _pings(h1, GATEWAY),
        # the tenant is not touched
        _next_hops(pe2, 5, NETWORK["pe1"]),
        _tenant_pings(pe1),
        # pe2 answers h1 into its own half of bd100
        _pings(h1, NETWORK["pe2"]),
    )


def test_bridge_domain_of_a_refused_device():
    """The peer loses the bridge domain, h1 keeps its gateway, and the tenant its
    network. A device that may be used brings all of it back, and
    beside the refused one it is one of two carriers"""
    pe1, pe2, h1, h2 = _gears()
    want = (
        (None,),
        [],
        [],
        [],
        False,
        ("resolved", "evpn-not-ready"),
        True,
        [SOURCE[500]],
        True,
        False,
    )
    with _replaced(100) as name:
        _expect(functools.partial(_bd100_gone, pe1, pe2, h1, h2), want, "bd100 refused")
        rows = [r for m in (HOST_MAC["h2"], ZERO_MAC) for r in _fdb(pe1, name, m)]
        assert rows == [], "rows of pe2's on the refused device"
        _vxlan(pe1, 100, "vx100c")
        try:
            _expect(
                functools.partial(_vni, pe1, 100, "state", "downReason"),
                ("Down", "ambiguous"),
                "bd100 with a second device",
            )
        finally:
            pe1.cmd_raises("ip link del vx100c")
        _expect(
            functools.partial(_vni, pe1, 100, "vtepIp"), (None,), "bd100 refused again"
        )


def test_l3vni_of_a_refused_device():
    """The tenant loses its routes in both directions, its bridge domain goes
    on as a layer 2 one"""
    pe1, pe2, h1, _ = _gears()

    def lost():
        return (
            _vni(pe1, 500, "state", "vxlanIntf"),
            _next_hops(pe2, 5, NETWORK["pe1"]),
            _red_route(pe1, NETWORK["pe2"]),
            _next_hops(pe2, 2, HOST_MAC["h1"]),
            _labels(pe2, HOST_MAC["h1"]),
            _red_route(pe2, HOST_IP["h1"]),
            _pings(h1, HOST_IP["h2"]),
            _gateway(pe1),
            _pings(h1, GATEWAY),
            _tenant_pings(pe1),
        )

    want = (
        ("Down", "None"),
        [],
        [],
        [SOURCE[100]],
        [(False, False)],
        [],
        True,
        ("resolved", "advertised"),
        True,
        False,
    )
    assert _labels(pe2, HOST_MAC["h1"]) == [(True, True)]
    with _replaced(500) as name:
        _expect(lost, want, "the L3VNI refused")
        assert _fdb(pe1, name, RMAC["pe2"]) == []


def _transport(pe, admin_state):
    vxlan = {"vxlan": {"admin-state": admin_state}}
    domain = {"domain": [{"name": "dc", "transport": vxlan}]}
    edits_ok(pe, [("merge", SERVICES, {"frr-services:services": domain})])


@pytest.mark.parametrize("admin_state", ["enable", "disable"])
@pytest.mark.parametrize("vni", [100, 300])
def test_declared_bridge_domain_without_instance_is_shown(vni, admin_state):
    """The show of the domain names the reason why a declared VNI has no
    instance, for a device for one VNI and for the single one. The show of the
    VNI has what zebra has an instance for: not this one"""
    pe1 = _gears()[0]
    _expect_served("before the instance goes")
    want = "transport disabled" if admin_state == "disable" else "no carrier"
    vid = vni - 270
    try:
        if admin_state == "disable":
            _transport(pe1, "disable")
        elif vni == 100:
            pe1.cmd_raises("ip link del vx100")
        else:
            pe1.cmd_raises(
                "bridge vlan del vid %d dev svd tunnel_info id %d" % (vid, vni)
            )
        _expect(functools.partial(_vni, pe1, vni, "vni"), (None,), "VNI %d" % vni)
        assert str(vni) not in _show(pe1, "show evpn vni")
        _expect(
            functools.partial(_declared, pe1, vni),
            [("pending", want)],
            "the declared VNI %d without an instance" % vni,
        )
    finally:
        if admin_state == "disable":
            _transport(pe1, "enable")
        elif vni == 100:
            _vxlan(pe1, 100)
        else:
            pe1.cmd_raises(
                "bridge vlan add vid %d dev svd tunnel_info id %d" % (vid, vni)
            )
        _expect_served("after the instance is back")
        _expect(functools.partial(_vni, pe1, 300, "vtepIp"), (SOURCE[300],), "VNI 300")


def test_refused_device_is_shown():
    "The one device of bd100 is there and refused: the show says so"
    pe1 = _gears()[0]
    with _replaced(100) as name:
        _expect(lambda: _device(pe1, name).get("name"), name, "zebra has the device")
        _expect(functools.partial(_vni, pe1, 100, "vtepIp"), (None,), "bd100 refused")
        _expect(
            functools.partial(_vni, pe1, 100, "vni", "state", "downReason"),
            (100, "Down", "link-other-namespace"),
            "bd100 with its refused device",
            count=10,
        )


def test_instances_serve_on_their_endpoints():
    """A bridge domain and its tenant with an endpoint each, those of their
    devices: nothing changes, whichever name they have"""
    own = {"a": (SOURCE[100], 4789), "b": (SOURCE[500], 4789)}
    with _endpoints(own, {100: "a", 500: "b"}):
        _expect_served("with endpoints")
        assert _vni(_gears()[0], 100, "downReason") == (None,)


def test_default_endpoint_is_that_of_all_others():
    """The endpoint default has the address of the L3VNI's device: bd100 and the
    VNIs of the single device are down. bd100 is back when it names its own"""
    with _endpoints({"default": (SOURCE[500], 4789)}) as pe1:
        for vni in (100, 300, 301):
            _expect(
                functools.partial(_vni, pe1, vni, "state", "downReason"),
                ("Down", "endpoint-address"),
                "VNI %d with the endpoint default" % vni,
            )
        _expect_back(500)
        edits_ok(pe1, _endpoint_edits({"a": (SOURCE[100], 4789)}, {100: "a"}))
        _expect_served("bd100 with an endpoint of its own")
        assert _vni(pe1, 300, "downReason") == ("endpoint-address",)
        edits_ok(pe1, [("remove", ENDPOINT % "default", None)])
        _expect(
            lambda: [_vni(pe1, vni, "downReason") for vni in (100, 300, 301)],
            [(None,)] * 3,
            "the endpoint default is gone",
        )
        _expect_served("bd100 with its own endpoint alone")


@pytest.mark.parametrize("vni", [100, 500])
@pytest.mark.parametrize(
    "address, port, reason",
    [("10.0.0.77", 4789, "endpoint-address"), (None, 8472, "endpoint-port")],
    ids=["address", "port"],
)
def test_endpoint_changes_in_the_configuration(vni, address, port, reason):
    "The commit takes the endpoint away from the device, and back to it"
    right = {"a": (SOURCE[vni], 4789)}
    with _endpoints(right, {vni: "a"}) as pe1:
        _expect_served("with the endpoint")
        edits_ok(pe1, _endpoint_edits({"a": (address or SOURCE[vni], port)}))
        _expect_down(vni, reason)
        edits_ok(pe1, _endpoint_edits(right))
        _expect_served("with the endpoint again")


@pytest.mark.parametrize("vni", [100, 500])
def test_device_changes_under_an_endpoint(vni):
    "The device gets another address by hand, and its own again"
    with _endpoints({"a": (SOURCE[vni], 4789)}, {vni: "a"}) as pe1:
        change = "ip link set vx%d type vxlan local %%s" % vni
        try:
            pe1.cmd_raises(change % SOURCE[300])
            _expect_down(vni, "endpoint-address")
        finally:
            pe1.cmd_raises(change % SOURCE[vni])
        _expect_served("with the device as before")


@pytest.mark.parametrize("vni", [100, 500])
def test_address_and_endpoint_move(vni):
    "The device moves first, then the endpoint: the new address is announced"
    with _endpoints({"a": (SOURCE[vni], 4789)}, {vni: "a"}) as pe1:
        change = "ip link set vx%d type vxlan local %%s" % vni
        try:
            pe1.cmd_raises(change % SOURCE[300])
            _expect_down(vni, "endpoint-address")
            edits_ok(pe1, _endpoint_edits({"a": (SOURCE[300], 4789)}))
            kind, text = (2, HOST_MAC["h1"]) if vni == 100 else (5, NETWORK["pe1"])
            _expect(
                functools.partial(_next_hops, _gears()[1], kind, text),
                [SOURCE[300]],
                "the route of VNI %d with the new address" % vni,
            )
        finally:
            pe1.cmd_raises(change % SOURCE[vni])


@pytest.mark.parametrize("vni", [100, 500])
def test_device_without_an_address_under_an_endpoint(vni):
    with _endpoints({"a": (SOURCE[vni], 4789)}, {vni: "a"}):
        with _replaced(vni, "dstport 4789"):
            _expect_down(vni, "endpoint-address")


def test_endpoint_edits_refused():
    "A name that is not there, a tenant without an L3VNI, an endpoint in use"
    pe1 = _gears()[0]
    edits_refused(
        pe1,
        _endpoint_edits({"a": (SOURCE[100], 4789)}, {100: "b"}),
        "endpoint",
        [SERVICES],
    )
    edits_refused(
        pe1,
        _endpoint_edits({"a": (SOURCE[500], 4789)}, {500: "a"})
        + [("remove", NAMES[500] + "/evpn/l3vni", None)],
        "l3vni",
        [SERVICES, "/frr-vrf:vrf"],
    )
    with _endpoints({"a": (SOURCE[100], 4789)}, {100: "a"}):
        edits_refused(pe1, [("remove", ENDPOINT % "a", None)], "endpoint", [SERVICES])


@pytest.mark.parametrize(
    "address", ["0.0.0.0", "127.0.0.1", "ff02::5", "::ffff:10.0.0.1"]
)
def test_endpoint_address_that_is_no_vtep_is_refused(address):
    edits_refused(
        _gears()[0],
        _endpoint_edits({"unused": (address, 4789)}),
        "cannot be the address of a VTEP",
        [SERVICES],
    )


def _stop_zebra(pe):
    pe.net.killRouterDaemons(["zebra"])


def _start_zebra(pe, options):
    pe.net.daemons_options["zebra"] = options
    error = pe.net.startRouterDaemons(["zebra"])
    assert error == "", "starting zebra: %s" % error


@contextlib.contextmanager
def _zebra_away(pe, options=""):
    "pe's zebra is stopped inside, started with options, and again without"
    before = pe.net.daemons_options.get("zebra", "")
    _stop_zebra(pe)
    try:
        yield
    finally:
        _start_zebra(pe, (before + " " + options).strip())
        pe.net.daemons_options["zebra"] = before


@pytest.mark.parametrize("vni", [100, 500])
def test_device_refused_while_zebra_is_away(vni):
    """bgpd keeps the routes while zebra is away and ends them when zebra,
    started again, does not name the instance"""
    pe1, pe2 = _gears()[:2]
    kind, text = (2, HOST_MAC["h1"]) if vni == 100 else (5, NETWORK["pe1"])
    _expect_served("before zebra stops")
    _stop_zebra(pe1)
    try:
        assert _next_hops(pe2, kind, text) == [SOURCE[vni]]
        pe1.cmd_raises("ip link del vx%d" % vni)
        pe2.cmd_raises(
            "ip link add vxfor type vxlan id %d dstport 14789 local %s nolearning"
            % (vni, SOURCE[vni])
        )
        pe2.cmd_raises("ip link set vxfor netns %d" % pe1.net.pid)
        _attach(pe1, "vxfor", vni)
        assert _next_hops(pe2, kind, text) == [SOURCE[vni]]
        _start_zebra(pe1, pe1.net.daemons_options.get("zebra", ""))
        _expect(
            functools.partial(_next_hops, pe2, kind, text),
            [],
            "pe2's route of the instance of %d" % vni,
        )
    finally:
        pe1.run("ip link del vxfor")
        _vxlan(pe1, vni)
        _expect_served("after pe1's device of %d is as before" % vni)


@pytest.mark.parametrize("vni", [100, 500])
def test_device_leaves_the_endpoint_while_zebra_is_away(vni):
    "The zebra that starts finds the device beside its endpoint"
    with _endpoints({"a": (SOURCE[vni], 4789)}, {vni: "a"}) as pe1:
        change = "ip link set vx%d type vxlan local %%s" % vni
        try:
            with _zebra_away(pe1):
                pe1.cmd_raises(change % SOURCE[300])
            _expect_down(vni, "endpoint-address")
        finally:
            pe1.cmd_raises(change % SOURCE[vni])
        _expect_served("with the device as before")


def _old_rows(pe, name):
    "Whether pe's device name has the old rows: flood entry, bridge's, its own"
    old = _fdb(pe, name, OLD_MAC)
    return (
        any(r.get("dst") == OLD_VTEP for r in _fdb(pe, name, ZERO_MAC)),
        any(r.get("master") and not r.get("dst") for r in old),
        any(r.get("dst") == OLD_VTEP for r in old),
    )


@pytest.mark.parametrize(
    "vni, refused",
    [(100, None), (100, "link"), (500, "link"), (100, "endpoint"), (500, "endpoint")],
    ids=["100-serves", "100-link", "500-link", "100-endpoint", "500-endpoint"],
)
def test_graceful_start_removes_old_rows(vni, refused):
    """What an earlier zebra wrote on the one device of an instance, and no
    route names now, is gone after a graceful start, also if the device is
    refused. Where bd100 serves, the rows of a MAC address alone: they show
    that the start has a sweep"""
    pe1 = _gears()[0]
    _expect_served("before zebra stops")
    replaced = contextlib.nullcontext("vx%d" % vni)
    beside = contextlib.nullcontext()
    if refused == "link":
        replaced = _replaced(vni)
    elif refused:
        beside = _endpoints({"a": ("10.0.0.77", 4789)}, {vni: "a"})
    with beside, replaced as name:
        if refused == "endpoint":
            _expect_down(vni, "endpoint-address")
        elif refused:
            state = "state" if vni == 500 else "vtepIp"
            want = "Down" if vni == 500 else None
            _expect(functools.partial(_vni, pe1, vni, state), (want,), "refused")
        try:
            with _zebra_away(pe1, "-K10"):
                pe1.cmd_raises(
                    "bridge fdb add %s dev %s master dynamic extern_learn"
                    % (OLD_MAC, name)
                )
                pe1.cmd_raises(
                    "bridge fdb add %s dev %s dst %s self dynamic extern_learn"
                    % (OLD_MAC, name, OLD_VTEP)
                )
                flood = refused is not None and vni == 100
                if flood:
                    pe1.cmd_raises(
                        "bridge fdb append %s dev %s dst %s self permanent"
                        % (ZERO_MAC, name, OLD_VTEP)
                    )
                assert _old_rows(pe1, name) == (flood, True, True)
            _expect(
                functools.partial(_old_rows, pe1, name),
                (False, False, False),
                "old rows of VNI %d on %s" % (vni, name),
                count=40,
            )
        finally:
            for where in ("master", "dst %s self" % OLD_VTEP):
                pe1.run("bridge fdb del %s dev %s %s" % (OLD_MAC, name, where))
            pe1.run("bridge fdb del %s dev %s dst %s self" % (ZERO_MAC, name, OLD_VTEP))
            with _zebra_away(pe1):
                pass
            if refused == "endpoint":
                _expect_down(vni, "endpoint-address")
    _expect_served("after zebra started as before")


@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0",
        "255.255.255.255",
        "127.0.0.1",
        "224.0.0.5",
        "169.254.1.1",
        "::",
        "::1",
        "ff02::5",
        "fe80::1",
        "::ffff:10.0.0.1",
    ],
)
def test_address_that_is_no_vtep_is_refused(address):
    "The tenant's own address, advertise-primary-ip"
    pe1, pe2, h1, _ = _gears()
    _expect_served("before the edit")
    data = {"frr-services:advertise-primary-ip": {"address": address}}
    try:
        edits_refused(
            pe1,
            [("merge", PRIMARY_IP, data)],
            "advertise-primary-ip/address",
            ["/frr-vrf:vrf"],
        )
    finally:
        edits_ok(pe1, [("remove", PRIMARY_IP, None)])


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
