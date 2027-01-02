#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Where the tunnels of an EVPN instance start, followed to its readers.

pe1, pe2 and pe3 share one segment in the VRF underlay, which the domain dc
names as its underlay. pe1 has a VXLAN device for each of the VNIs 100, 200
and 400 and a single one for 300 and 301, each with a source address of its
own. The tenant red has the L3VNI 500 on all three, pe2 and pe3 with the
same router MAC.

The source address and the group of a device change under pe1's running
zebra. What reads them has to follow: bgpd and with it the peers, PIM, the
router MACs and the Ethernet segments. The settings of duplicate address
detection are the domain's, whichever VRF a device is in, and the show says
from which VRF a tunnel runs.
"""

import functools
import ipaddress
import json
import os
import signal
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import required_linux_kernel_version
from lib.evpn_segment import segment_ok, type3
from lib.mgmt_edit import config, edits_ok
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.pimd]

PES = ("pe1", "pe2", "pe3")
MAC1 = "00:00:5e:00:53:01"
MAC2 = "00:00:5e:00:53:02"
MAC3 = "00:00:5e:00:53:03"
RMAC = {
    "pe1": "00:00:5e:00:53:51",
    "pe2": "00:00:5e:00:53:52",
    "pe3": "00:00:5e:00:53:52",
}
ESI = "03:44:38:39:ff:ff:01:00:00:01"
SERVICES = "/frr-services:services"


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in PES:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name], nodeif="%s-eth0" % name)


def _bridge(pe, vni, extra=""):
    pe.cmd_raises("ip link add br%d %s type bridge stp_state 0" % (vni, extra))
    pe.cmd_raises("ip link set br%d type bridge mcast_snooping 0" % vni)
    pe.cmd_raises("ip link set br%d addrgenmode none" % vni)


def _vxlan(pe, vni, source, link=None, port=4789):
    "The VXLAN device of vni in the bridge br<vni>, its tunnels from source"
    pe.cmd_raises(
        "ip link add vx%d type vxlan id %d dstport %d local %s dev %s nolearning"
        % (vni, vni, port, source, link or "%s-eth0" % pe.name)
    )
    pe.cmd_raises("ip link set vx%d master br%d addrgenmode none" % (vni, vni))
    pe.cmd_raises("bridge link set dev vx%d learning off" % vni)
    pe.cmd_raises("ip link set vx%d up" % vni)


def _access(pe, vni, mac):
    "A port of br<vni> with the MAC address mac behind it"
    pe.cmd_raises("ip link add acc%d type dummy" % vni)
    pe.cmd_raises("ip link set acc%d master br%d up" % (vni, vni))
    pe.cmd_raises("bridge fdb add %s dev acc%d master static" % (mac, vni))


def _linux(pe):
    pe.cmd_raises("ip link add underlay type vrf table 1001")
    pe.cmd_raises("ip link add red type vrf table 1002")
    pe.cmd_raises("ip link set underlay up")
    pe.cmd_raises("ip link set red up")
    pe.cmd_raises("ip link set %s-eth0 master underlay" % pe.name)


def _overlay(pe):
    number = int(pe.name[2:])
    source = "10.0.0.%d" % number
    _bridge(pe, 500, "address %s" % RMAC[pe.name])
    pe.cmd_raises("ip link set br500 master red up")
    _vxlan(pe, 500, source)
    if pe.name == "pe3":
        return
    _bridge(pe, 100)
    pe.cmd_raises("ip link set br100 up")
    _vxlan(pe, 100, source)
    _access(pe, 100, MAC1 if pe.name == "pe1" else MAC2)
    if pe.name == "pe2":
        return
    _bridge(pe, 200)
    pe.cmd_raises("ip link set br200 up")
    _vxlan(pe, 200, "10.0.0.11")
    # the single device
    pe.cmd_raises("ip link add brs type bridge stp_state 0 vlan_filtering 1")
    pe.cmd_raises("ip link set brs addrgenmode none up")
    pe.cmd_raises(
        "ip link add svd type vxlan dstport 4790 local 10.0.0.12 dev pe1-eth0 "
        "nolearning external"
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
    for name in PES:
        _linux(tgen.gears[name])
        extra = [(TopoRouter.RD_PIM, "")] if name == "pe1" else None
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=extra
        )
    tgen.start_router()
    for name in PES:
        _overlay(tgen.gears[name])


def teardown_module(_mod):
    get_topogen().stop_topology()


def _show(pe, command):
    "The JSON object pe answers command with, empty if it has none"
    out = pe.vtysh_cmd(command + " json")
    assert "Unknown command" not in out, out
    try:
        shown = json.loads(out)
    except ValueError:
        return {}
    return shown if isinstance(shown, dict) else {}


def _expect(func, want, what, count=60):
    ok, got = topotest.run_and_expect(func, want, count=count, wait=1)
    assert ok, "%s: %s, not %s" % (what, got, want)


def _next_hops(pe, kind, text, rd=None):
    """The next hops pe's bgpd has for the EVPN routes of type kind whose
    prefix has text, sorted. Of all route distinguishers, or of rd alone"""
    found = set()

    def walk(node):
        if isinstance(node, dict):
            for hop in node.get("nexthops", []):
                found.add(hop.get("ip"))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    for name, routes in _show(pe, "show bgp l2vpn evpn route").items():
        if not isinstance(routes, dict) or rd not in (None, name):
            continue
        for prefix, entry in routes.items():
            if prefix.startswith("[%d]:" % kind) and text in prefix:
                walk(entry)
    return sorted(found)


def _imet_of(pe, origin, vni):
    "The next hops pe has for the multicast route of origin's VNI"
    rd = _show(origin, "show bgp l2vpn evpn vni %d" % vni).get("rd")
    return _next_hops(pe, 3, "", rd) if rd else None


def _vni(pe, vni, key):
    return _show(pe, "show evpn vni %d" % vni).get(key)


def _vni_adds(pe):
    "How many VNI_ADD messages zebra sent to bgpd"
    clients = _show(pe, "show zebra client").get("bgp", [])
    return sum(c.get("evpn", {}).get("vni", {}).get("add", 0) for c in clients)


def _settled_adds(pe):
    "_vni_adds() once three reads in a row, a second apart, agree"
    reads = []

    def same():
        reads.append(_vni_adds(pe))
        return len(reads) > 2 and len(set(reads[-3:])) == 1

    _expect(same, True, "the count of VNI_ADD settles")
    return reads[-1]


def _imet(vni_source):
    "What the prefix of a multicast route from vni_source ends with"
    return "[%s]" % vni_source


def test_routes_have_the_devices_addresses():
    tgen = get_topogen()
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]

    for vni, source in (
        (100, "10.0.0.1"),
        (200, "10.0.0.11"),
        (300, "10.0.0.12"),
        (301, "10.0.0.12"),
    ):
        _expect(functools.partial(_vni, pe1, vni, "vtepIp"), source, "VNI %d" % vni)
        _expect(
            functools.partial(_imet_of, pe2, pe1, vni),
            [source],
            "pe2's multicast route of VNI %d" % vni,
        )
    _expect(functools.partial(_next_hops, pe2, 2, MAC1), ["10.0.0.1"], "MAC of VNI 100")


def test_address_of_a_device_changes():
    """The peer sees the routes from the new address, bgpd is told once"""
    tgen = get_topogen()
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]

    before = _settled_adds(pe1)
    pe1.cmd_raises("ip link set vx100 type vxlan local 10.0.0.21")
    _expect(
        functools.partial(_next_hops, pe2, 2, MAC1), ["10.0.0.21"], "MAC of VNI 100"
    )
    _expect(
        functools.partial(_imet_of, pe2, pe1, 100),
        ["10.0.0.21"],
        "pe2's multicast route of VNI 100",
    )
    assert _settled_adds(pe1) - before == 1, "one VNI_ADD for the one VNI"
    device = _show(pe1, "show interface vx100").get("vx100", {})
    assert device.get("vtepIp") == "10.0.0.21", "the device's own show"


def test_address_of_a_single_device_changes():
    """One message to bgpd for each of its VNIs: each has the new address at the
    peer, so each was announced, and there are no more messages than VNIs"""
    tgen = get_topogen()
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]

    before = _settled_adds(pe1)
    pe1.cmd_raises("ip link set svd type vxlan local 10.0.0.22")
    for vni in (300, 301):
        _expect(
            functools.partial(_vni, pe1, vni, "vtepIp"), "10.0.0.22", "VNI %d" % vni
        )
        _expect(
            functools.partial(_imet_of, pe2, pe1, vni),
            ["10.0.0.22"],
            "pe2's multicast route of VNI %d" % vni,
        )
    _expect(
        functools.partial(_next_hops, pe2, 3, _imet("10.0.0.12")),
        [],
        "pe2's multicast route from the old address",
    )
    assert _settled_adds(pe1) - before == 2, "one VNI_ADD for each of the two VNIs"


def test_address_goes_and_comes_back():
    """Without an address the routes stay, from bgpd's router ID. The address
    that comes back is another one, so it can only be the device's"""
    tgen = get_topogen()
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]

    pe1.cmd_raises("ip link set vx100 type vxlan local 0.0.0.0")
    _expect(
        functools.partial(_next_hops, pe2, 2, MAC1),
        ["10.0.0.1"],
        "MAC of VNI 100 from the router ID",
    )
    for source in ("10.0.0.21", "10.0.0.1"):
        pe1.cmd_raises("ip link set vx100 type vxlan local " + source)
        _expect(functools.partial(_vni, pe1, 100, "vtepIp"), source, "VNI 100")
        _expect(functools.partial(_next_hops, pe2, 2, MAC1), [source], "MAC of VNI 100")


def test_address_and_bridge_change_together():
    """VNI 200 is of the tenant red. Its device goes to a bridge of red and to
    another address in one request, and back. pe2 has the VNI's multicast route
    from the new address, and red's route to the host behind it, while the
    bridge is red's: bgpd publishes no VNI whose bridge is another tenant's"""
    tgen = get_topogen()
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    vpls = "/frr-services:services/vpls[name='bd200']/vrf"
    host = "192.0.2.201"

    def instance():
        return tuple(_vni(pe1, 200, key) for key in ("vtepIp", "tenantVrf"))

    def multicast_route():
        return _imet_of(pe2, pe1, 200) or []

    def host_route():
        "The next hops of red's route to the host at pe2"
        entries = _show(pe2, "show ip route vrf red %s/32" % host)
        return [
            hop.get("ip")
            for routes in entries.values()
            for route in routes
            for hop in route.get("nexthops", [])
        ]

    tenant = {"frr-services:services": {"vpls": [{"name": "bd200", "vrf": "red"}]}}
    edits_ok(pe1, [("merge", SERVICES, tenant)])
    _expect(multicast_route, [], "VNI 200 of red, its bridge not in red")
    _bridge(pe1, 201)
    pe1.cmd_raises("ip link set br201 master red up")
    _access(pe1, 201, MAC3)

    pe1.cmd_raises("ip link set vx200 master br201 type vxlan local 10.0.0.31")
    _expect(instance, ("10.0.0.31", "red"), "VNI 200 in red's bridge")
    _expect(multicast_route, ["10.0.0.31"], "VNI 200 in red's bridge at pe2")
    pe1.cmd_raises(
        "ip neigh replace %s lladdr %s dev br201 nud reachable proto kernel"
        % (host, MAC3)
    )
    _expect(host_route, ["10.0.0.31"], "red's route to the host at pe2")

    pe1.cmd_raises("ip link set vx200 master br200 type vxlan local 10.0.0.11")
    _expect(instance, ("10.0.0.11", "default"), "VNI 200 in the bridge before")
    _expect(multicast_route, [], "VNI 200 in the bridge before at pe2")
    _expect(host_route, [], "red's route to the host, the VNI left red")
    edits_ok(pe1, [("delete", vpls, None)])
    _expect(multicast_route, ["10.0.0.11"], "VNI 200 without a tenant at pe2")
    pe1.cmd_raises("ip link del acc201")
    pe1.cmd_raises("ip link del br201")


def _pim_groups(pe):
    "The (source, group) pairs PIM has from zebra, the source * of a parent too"
    out = _show(pe, "show ip pim vxlan-groups")
    return sorted(
        (source, group)
        for group, sources in out.items()
        if isinstance(sources, dict)
        for source in sources
    )


def test_pim_has_the_groups_of_the_vnis():
    """After each change of a group or an address PIM has the pairs of the
    VNIs that are there and no other"""
    pe1 = get_topogen().gears["pe1"]

    def pairs(vni):
        return (_vni(pe1, vni, "vtepIp"), _vni(pe1, vni, "mcastGroup"))

    assert _pim_groups(pe1) == [], "no VNI has a group yet"
    for change, want in (
        ("vx200 type vxlan group 239.1.1.1 dev pe1-eth0", ("10.0.0.11", "239.1.1.1")),
        ("vx200 type vxlan group 239.1.1.2 dev pe1-eth0", ("10.0.0.11", "239.1.1.2")),
        ("vx200 type vxlan local 10.0.0.31", ("10.0.0.31", "239.1.1.2")),
        ("vx200 type vxlan local 10.0.0.11", ("10.0.0.11", "239.1.1.2")),
    ):
        pe1.cmd_raises("ip link set " + change)
        _expect(functools.partial(pairs, 200), want, "VNI 200 after " + change)
        _expect(
            functools.partial(_pim_groups, pe1),
            [("*", want[1]), want],
            "PIM after " + change,
        )


def _set_detection(pes, detect):
    for pe in pes:
        dad = {"duplicate-address-detection": {"detect": detect}}
        domain = {"domain": [{"name": "dc", "evpn": dad}]}
        edits_ok(pe, [("merge", SERVICES, {"frr-services:services": domain})])


def _neighbor(pe, ip):
    return _show(pe, "show evpn arp-cache vni 100 ip %s" % ip)


def _ip_moves(ip, times):
    """The IP address ip is with pe1's host and pe2's in turn. The neighbor
    pe1 has at the end"""
    tgen = get_topogen()
    pes = ((tgen.gears["pe1"], MAC1), (tgen.gears["pe2"], MAC2))

    for i in range(times):
        here, mac = pes[i % 2]
        there = pes[(i + 1) % 2][0]
        here.cmd_raises(
            "ip neigh replace %s lladdr %s dev br100 nud reachable proto kernel"
            % (ip, mac)
        )
        for pe, kind in ((here, "local"), (there, "remote")):
            _expect(
                lambda pe=pe: tuple(_neighbor(pe, ip).get(k) for k in ("type", "mac")),
                (kind, mac),
                "%s after move %d" % (pe.name, i),
            )
    return _neighbor(tgen.gears["pe1"], ip)


def test_moving_ip_address_with_detection_on():
    """The domain detects duplicates, the default VRF, which the VXLAN
    device is in, has no such setting: the address is found"""
    neighbor = _ip_moves("192.0.2.77", 4)
    assert neighbor.get("isDuplicate") is True, neighbor


def test_moving_ip_address_with_detection_off():
    tgen = get_topogen()
    pes = (tgen.gears["pe1"], tgen.gears["pe2"])

    _set_detection(pes, "disable")
    neighbor = _ip_moves("192.0.2.78", 4)
    assert neighbor.get("isDuplicate") is False, neighbor
    _set_detection(pes, "enable")


def _rmac(pe):
    "The VTEP the router MAC of pe2 and pe3 leads to"
    out = _show(pe, "show evpn rmac vni 500 mac %s" % RMAC["pe2"])
    return out.get("vtepIp") or out.get(RMAC["pe2"], {}).get("vtepIp")


def _rmac_row(pe):
    "The VTEPs of that router MAC in the kernel's table of vx500"
    rows = json.loads(pe.cmd_raises("bridge -j fdb show dev vx500"))
    return [r["dst"] for r in rows if r.get("mac") == RMAC["pe2"] and "dst" in r]


def _hops(pe):
    "The VTEPs of red's next hops, an IPv4-mapped one as IPv4"
    found = set()
    for key, value in _show(pe, "show evpn next-hops vni 500").items():
        if isinstance(value, dict):
            address = ipaddress.ip_address(value.get("nexthopIp", key))
            found.add(str(getattr(address, "ipv4_mapped", None) or address))
    return sorted(found)


def _routes(pe):
    "The routes of red from the other VTEPs"
    routes = _show(pe, "show ip route vrf red bgp")
    return sorted(prefix for prefix in routes if prefix.startswith("10.100."))


def test_router_mac_after_the_source_family_changed():
    """Two VTEPs share a router MAC. The tunnel source goes to IPv6 and back,
    each time with a new device as the kernel asks. Then the VTEP the router
    MAC leads to goes: it leads to the other one"""
    tgen = get_topogen()
    pe1 = tgen.gears["pe1"]
    both = ["10.0.0.2", "10.0.0.3"]

    _expect(functools.partial(_hops, pe1), both, "next hops of red")
    for source in ("2001:db8::1", "10.0.0.1"):
        pe1.cmd_raises("ip link del vx500")
        _expect(functools.partial(_routes, pe1), [], "red's routes without a device")
        _vxlan(pe1, 500, source)
        _expect(functools.partial(_vni, pe1, 500, "localVtepIp"), source, "L3VNI")
    # with the IPv6 source red has no next hop: both VTEPs are IPv4
    _expect(functools.partial(_hops, pe1), both, "next hops of red, IPv4 again")
    _expect(lambda: _rmac(pe1) in both, True, "router MAC with an IPv4 VTEP")

    chosen = _rmac(pe1)
    _expect(functools.partial(_rmac_row, pe1), [chosen], "the kernel's router MAC")
    other = [hop for hop in both if hop != chosen][0]
    gone = tgen.gears["pe" + chosen[-1]]
    gone.cmd_raises("ip link set %s-eth0 down" % gone.name)
    _expect(
        functools.partial(_hops, pe1), [other], "next hops of red with one VTEP gone"
    )
    assert _rmac(pe1) == other, "the router MAC leads to the VTEP that is left"
    _expect(functools.partial(_rmac_row, pe1), [other], "the kernel's router MAC")
    gone.cmd_raises("ip link set %s-eth0 up" % gone.name)
    _expect(functools.partial(_hops, pe1), both, "next hops of red with both VTEPs")


@pytest.mark.parametrize("bgpd", ["runs", "is held"])
def test_router_mac_after_the_device_went_down_and_up(bgpd):
    """The kernel takes the router MAC's row away when vx500 goes down. zebra has
    it written again without a word of bgpd, on the device that is down, and
    the row stands once the device is up"""
    pe1 = get_topogen().gears["pe1"]
    row = functools.partial(_rmac_row, pe1)

    _expect(lambda: len(row()), 1, "the kernel's router MAC")
    before = row()
    daemon = pe1.claim_locked_pidfile("/var/run/frr/bgpd.pid")
    if bgpd == "is held":
        assert daemon.signal(signal.SIGSTOP), "bgpd is not there"
    try:
        pe1.cmd_raises("ip link set vx500 down")
        # zebra sees both changes, not only the last state
        time.sleep(2)
        pe1.cmd_raises("ip link set vx500 up")
        topotest.expect_within(row, before, 10, "the router MAC's row is back")
        time.sleep(2)
        assert row() == before, "the router MAC's row stays on the device that is up"
    finally:
        daemon.signal(signal.SIGCONT)
    _expect(functools.partial(_hops, pe1), ["10.0.0.2", "10.0.0.3"], "next hops of red")


def test_l3vni_that_is_down_gets_another_address():
    """br500 is the SVI of red's L3VNI until it filters VLANs. The device of the
    L3VNI gets another address then: pe2 keeps no route of red from the address
    before. It is the SVI again, and the routes come from the address of now"""
    tgen = get_topogen()
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    route = functools.partial(_next_hops, pe2, 5, "[10.100.1.1]")

    _expect(route, ["10.0.0.1"], "red's route of pe1 at pe2")
    pe1.cmd_raises("ip link set br500 type bridge vlan_filtering 1")
    pe1.cmd_raises("ip link set vx500 type vxlan local 10.0.0.21")
    _expect(route, [], "red's route of pe1, its L3VNI has no SVI")
    assert _vni(pe1, 500, "downReason") == "no-svi", "the L3VNI is down"

    pe1.cmd_raises("ip link set br500 type bridge vlan_filtering 0")
    for source in ("10.0.0.31", "10.0.0.1"):
        pe1.cmd_raises("ip link set vx500 type vxlan local " + source)
        _expect(route, [source], "red's route of pe1 at pe2, the SVI is back")
    _expect(functools.partial(_hops, pe1), ["10.0.0.2", "10.0.0.3"], "next hops of red")


def _underlay(pe, vni):
    end = _vni(pe, vni, "endpoint") or {}
    return tuple(end.get(k) for k in ("underlay", "underlayVrf", "declaredUnderlayVrf"))


def test_show_says_where_the_tunnel_runs():
    """The link of vx400 is in the default VRF, not in the declared underlay:
    the show says so and the routes go on. With the link in the declared VRF
    and the tunnel opened again they agree"""
    tgen = get_topogen()
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    route = functools.partial(_next_hops, pe2, 3, _imet("10.0.0.14"))

    pe1.cmd_raises("ip link add low400 type dummy")
    pe1.cmd_raises("ip link set low400 up")
    _bridge(pe1, 400)
    pe1.cmd_raises("ip link set br400 up")
    # the kernel opens a port in one VRF or in all of them, not both
    _vxlan(pe1, 400, "10.0.0.14", "low400", port=4791)
    _expect(route, ["10.0.0.14"], "pe2's multicast route of VNI 400")

    _expect(
        functools.partial(_underlay, pe1, 400),
        ("mismatch", "default", "underlay"),
        "a link in the default VRF",
        count=10,
    )
    _expect(
        functools.partial(_underlay, pe1, 100),
        ("match", "underlay", "underlay"),
        "a link in the declared VRF",
        count=10,
    )
    pe1.cmd_raises("ip link set low400 master underlay")
    pe1.cmd_raises("ip link set vx400 down")
    pe1.cmd_raises("ip link set vx400 up")
    _expect(
        functools.partial(_underlay, pe1, 400),
        ("match", "underlay", "underlay"),
        "the link moved into the declared VRF",
        count=10,
    )
    _expect(route, ["10.0.0.14"], "pe2's multicast route of VNI 400")


def test_show_follows_the_lower_link():
    """vx400 gets a lower link that is made after it. The link is renamed while
    it is down and goes into the declared VRF. bgpd hears of none of that"""
    pe1 = get_topogen().gears["pe1"]

    def link():
        end = _vni(pe1, 400, "endpoint") or {}
        device = _show(pe1, "show interface vx400").get("vx400", {})
        return tuple(end.get(k) for k in ("link", "linkState", "underlay")) + (
            device.get("linkInterface"),
        )

    pe1.cmd_raises("ip link add low401 type dummy")
    pe1.cmd_raises("ip link set low401 up")
    pe1.cmd_raises("ip link set vx400 type vxlan dev low401")
    # nothing but the event of the link brings this, a later one must not pass
    want = ("low401", "found", "mismatch", "low401")
    topotest.expect_within(link, want, 10, "another lower link")

    before = _settled_adds(pe1)
    pe1.cmd_raises("ip link set low401 down")
    pe1.cmd_raises("ip link set low401 name low402")
    pe1.cmd_raises("ip link set low402 up")
    want = ("low402", "found", "mismatch", "low402")
    topotest.expect_within(link, want, 10, "the link renamed")
    pe1.cmd_raises("ip link set low402 master underlay")
    want = ("low402", "found", "match", "low402")
    topotest.expect_within(link, want, 10, "the link in the VRF")
    assert _settled_adds(pe1) == before, "bgpd is not told of a lower link"


def _received(pe, device):
    stats = json.loads(pe.cmd_raises("ip -j -s link show dev " + device))
    return stats[0]["stats64"]["rx"]["packets"]


def test_packets_leave_in_the_declared_vrf():
    """Where the show says that the tunnel is in the declared VRF, a frame to
    the host behind pe2 gets there: only that VRF has the way to it"""
    tgen = get_topogen()
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    frame = "bytes.fromhex('%s%s88b5') + bytes(50)" % (
        MAC2.replace(":", ""),
        MAC1.replace(":", ""),
    )

    _expect(
        functools.partial(_underlay, pe1, 100),
        ("match", "underlay", "underlay"),
        "VNI 100",
        count=10,
    )
    before = _received(pe2, "vx100")
    pe1.cmd_raises(
        'python3 -c "import socket; s = socket.socket(socket.AF_PACKET, '
        "socket.SOCK_RAW); s.bind(('vx100', 0)); s.send(%s)\"" % frame
    )
    # the longer this looks, the more a packet of something else can pass for it
    topotest.expect_within(
        lambda: _received(pe2, "vx100") > before, True, 10, "the frame at pe2"
    )


def test_segment_when_the_address_it_follows_goes():
    """The routes of a segment carry the address of an instance that has one,
    and it is the one zebra names. The last case: the first segment turns
    duplicate address detection off until zebra ends"""
    tgen = get_topogen()
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    devices = {"10.0.0.1": "vx100", "10.0.0.11": "vx200", "10.0.0.22": "svd"}

    pe1.cmd_raises("ip link add memb1 type dummy")
    pe1.cmd_raises("ip link add bond1 type bond mode active-backup")
    pe1.cmd_raises("ip link set memb1 master bond1")
    # beside a device for one VNI zebra holds the port of a segment down
    pe1.cmd_raises("ip link set bond1 master brs up")
    config(pe1, "configure terminal\nevpn mh startup-delay 0\n")
    segment_ok(pe1, "bond1", type3("44:38:39:ff:ff:01", 1))

    def followed():
        return _show(pe1, "show evpn").get("esOriginatorIp")

    _expect(lambda: followed() in devices, True, "the segment follows an instance")
    old = followed()
    _expect(
        functools.partial(_next_hops, pe2, 4, ESI), [old], "pe2's route of the segment"
    )

    # the VNIs of the other devices keep theirs
    pe1.cmd_raises("ip link set %s type vxlan local 0.0.0.0" % devices[old])
    _expect(
        lambda: followed() not in (None, old),
        True,
        "the segment leaves the old address",
    )
    others = ["10.0.0.1", "10.0.0.11", "10.0.0.14", "10.0.0.22"]
    others.remove(old)

    def route():
        hops, now = _next_hops(pe2, 4, ESI), followed()
        return now in others and hops == [now] or (now, hops)

    what = "zebra's address of the segment and pe2's route of it"
    _expect(route, True, what, count=30)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
