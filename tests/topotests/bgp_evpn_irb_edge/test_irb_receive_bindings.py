#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The Default Gateway community, which binding of an address wins,
device MACs that come and go, and the list of anycast peers.

Topology, fixtures and helpers: irb_receive_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    BGP,
    HOSTS,
    LEAF_LO,
    ROOT,
    VMAC4,
    VPLS,
    bd,
    check_oper_setting,
    check_std,
    check_type2,
    config,
    edit_ok,
    edits_ok,
    effective,
    expect,
    holds,
    host_mac,
    irb_mode1,
    ping,
    services,
    set_leaf,
    set_levels,
    vip,
    vpls,
    zebra_mac,
)
from lib.common_config import (
    kill_router_daemons,
    start_router_daemons,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_l3vni as setup_module,
    teardown_module,
    DG_STATES,
    EXABGP6_CONF,
    INJ_IP,
    _tgen,
    check_fdb_not_on_vxlan,
    check_fdb_remote,
    check_injected,
    check_mac_local,
    check_neigh,
    check_neigh_kernel,
    check_neigh_kernel_mac,
    check_peer,
    check_refused,
    check_remote_mac,
    check_vrf_route,
    inject,
    injector_peer,
    link_mac,
    receive_state,
    reload_injector,
    route,
    route5,
    set_default_gateway_community,
    stop_injector,
)


def test_default_gateway_community_knob():
    """In every state of the node and domain defaults and the bridge domain
    override, a route with the default gateway community and without the
    static flag installs static exactly where the effective value is
    as-static, and a peer's anycast route with it is a static peer there.
    Routes with the static flag stay static and routes with neither stay
    dynamic whatever the knob says. Bridge domain 200 has no override and
    follows the domain, then the node. oper-receive and receive-origin of
    both bridge domains say the value in use and its level. Each change
    applies in place, both ways."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    dg_only = route(
        "02:aa:00:00:00:05", "10.0.100.95", static=False, default_gateway=True
    )
    dg_static = route("02:aa:00:00:00:06", "10.0.100.94", default_gateway=True)
    static_only = route("02:aa:00:00:00:08", "10.0.100.92")
    plain = route("02:aa:00:00:00:09", "10.0.100.91", static=False)
    dg_only_200 = route(
        "02:aa:00:00:00:0a", "10.0.200.95", vni=200, static=False, default_gateway=True
    )
    anycast_dg = route(VMAC4, vip(100), static=False, default_gateway=True)
    inject(tgen, [dg_only, dg_static, static_only, plain, dg_only_200, anycast_dg])

    for glob, domain, bridge in DG_STATES:
        values = {"global": glob, "domain": domain, "bridge-domain": bridge}
        set_levels(leaf2, "default-gateway-community/receive", values)
        v100 = effective(values, default="ignore")
        v200 = effective(values, ("global", "domain"), default="ignore")
        on100 = v100[0] == "as-static"
        on200 = v200[0] == "as-static"
        state = "global %s, domain %s, bd100 %s" % (glob, domain, bridge)
        for vni, (value, origin) in ((100, v100), (200, v200)):
            expect(
                check_oper_setting,
                leaf2,
                vni,
                "default-gateway-community",
                "oper-receive",
                value,
                "receive-origin",
                origin,
                count=15,
            )
        for r, vni, static in (
            (dg_only, 100, on100),
            (dg_static, 100, True),
            (static_only, 100, True),
            (plain, 100, False),
            (dg_only_200, 200, on200),
        ):
            expect(check_fdb_remote, leaf2, r["mac"], vni, static, count=15)
        expect(check_peer, leaf2, 100, INJ_IP, static=on100, count=15)
        assert check_fdb_remote(leaf2, dg_only["mac"], 100, on100) is None, state

    stop_injector()


def test_default_gateway_community_local_host():
    """A host behind leaf2 sending from a MAC a peer advertises with the
    default gateway community only takes the MAC over while the community
    does not count as static. While it does, the bridge keeps the peer's
    sticky entry and the MAC stays remote."""
    tgen = _tgen()
    leaf2, h2 = tgen.gears["leaf2"], tgen.gears["h2"]
    mac = "02:aa:00:00:00:0b"
    orig = host_mac(h2)
    gw = route(mac, "10.0.200.94", vni=200, static=False, default_gateway=True)

    def check_mac(kind):
        m = zebra_mac(leaf2, 200, mac)
        return (
            None
            if m and m.get("type") == kind
            else "leaf2 %s: %s, expected %s" % (mac, m, kind)
        )

    def host_sends():
        h2.run("ip link set h2-eth0 address %s" % mac)
        h2.run("ping -c 2 -W 1 %s" % vip(200))
        h2.run("ip link set h2-eth0 address %s" % orig)

    set_default_gateway_community(leaf2, "as-static")
    inject(tgen, [gw])
    expect(check_fdb_remote, leaf2, mac, 200, True)
    host_sends()
    assert check_mac("remote") is None
    expect(check_fdb_remote, leaf2, mac, 200, True)

    set_default_gateway_community(leaf2, "ignore")
    expect(check_fdb_remote, leaf2, mac, 200, False)
    host_sends()
    expect(check_mac, "local")

    stop_injector()
    set_default_gateway_community(leaf2, None)
    h2.run("ip neigh flush all")


def test_refused_route_replaces_binding():
    """A peer route for an address installs, then a route with a higher
    sequence binds the address to the MAC of leaf2's bridge. BGP selects
    it, zebra refuses it, and the binding it replaces goes too: neither
    zebra nor the kernel keep the old one. Withdrawn, the old route is the
    best again and installs."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ip, other = "10.0.100.80", "02:aa:00:00:00:50"
    old = route(other, ip, static=False)
    inject(tgen, [old])
    expect(check_neigh, leaf2, 100, ip, "remote", other)
    expect(check_neigh_kernel, leaf2, "vlan100", ip, True)
    reload_injector(
        tgen, [old, route(link_mac(leaf2, "bridge"), ip, static=False, seq=1)]
    )
    expect(check_injected, leaf2, 2)
    expect(check_neigh, leaf2, 100, ip, None)
    expect(check_neigh_kernel, leaf2, "vlan100", ip, False)
    reload_injector(tgen, [old])
    expect(check_injected, leaf2, 1)
    expect(check_neigh, leaf2, 100, ip, "remote", other)
    stop_injector()


def test_device_mac_comes_and_goes():
    """A peer's MAC that a device on leaf2 takes leaves zebra and the
    VXLAN port, also while the device is down, and comes back when the
    device goes. A route refused on arrival installs once the device
    with its MAC goes away."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, mac2 = "02:aa:00:00:00:51", "02:aa:00:00:00:52"
    before = receive_state(leaf2, 100).get("device-mac", 0)
    leaf2.cmd_raises("ip link add devy type dummy")
    leaf2.cmd_raises("ip link set devy address %s up" % mac2)
    inject(tgen, [route(mac, static=False), route(mac2, static=False)])
    expect(check_fdb_remote, leaf2, mac, 100, False)
    assert check_remote_mac(leaf2, 100, mac2, False) is None

    leaf2.cmd_raises("ip link add devx type dummy")
    leaf2.cmd_raises("ip link set devx address %s up" % mac)
    expect(check_remote_mac, leaf2, 100, mac, False)
    expect(check_fdb_not_on_vxlan, leaf2, mac, 100)
    expect(check_refused, leaf2, 100, "device-mac", minimum=before + 2)
    leaf2.cmd_raises("ip link set devx down")
    assert check_remote_mac(leaf2, 100, mac, False) is None
    leaf2.cmd_raises("ip link del devx")
    expect(check_fdb_remote, leaf2, mac, 100, False)
    expect(check_remote_mac, leaf2, 100, mac, True)

    leaf2.cmd_raises("ip link del devy")
    expect(check_fdb_remote, leaf2, mac2, 100, False)
    expect(check_remote_mac, leaf2, 100, mac2, True)
    stop_injector()


def test_router_mac_of_down_interface_not_imported():
    """A down interface still owns its MAC: a route whose router MAC it is
    stays out of the VRF until the interface is gone."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    rmac = "02:aa:00:00:00:45"
    inject(tgen, [route5("203.0.113.0/24", rmac)])
    expect(check_vrf_route, leaf2, "203.0.113.0/24")
    leaf2.cmd_raises("ip link add rmacy type dummy")
    leaf2.cmd_raises("ip link set rmacy address %s up" % rmac)
    expect(check_vrf_route, leaf2, "203.0.113.0/24", present=False)
    leaf2.cmd_raises("ip link set rmacy down")
    assert check_vrf_route(leaf2, "203.0.113.0/24", present=False) is None
    leaf2.cmd_raises("ip link del rmacy")
    expect(check_vrf_route, leaf2, "203.0.113.0/24")
    stop_injector()


def test_held_address_refused_in_every_route_mode():
    """leaf2's anycast set of bd100 holds its address whatever it
    advertises: with routes mac or none a peer's route for the address
    with another MAC is refused as with mac-ip, the address stays leaf2's
    own and the peer is reported with the other MAC."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other = "02:aa:00:00:00:53"
    before = receive_state(leaf2, 100).get("irb-address", 0)
    inject(tgen, [route(other, vip(100), static=False)])
    expect(check_refused, leaf2, 100, "irb-address", minimum=before + 1)
    try:
        for mode in ("mac", "none", "mac-ip"):
            set_leaf(leaf2, 100, "irb/anycast[name=gw]/advertise/routes", mode)
            # the set's own route goes, BGP selects the peer's
            expect(
                check_type2,
                tgen.gears["spine"],
                leaf2,
                100,
                absent=[] if mode == "mac-ip" else [(VMAC4, vip(100))],
            )
            expect(check_neigh, leaf2, 100, vip(100), "local", VMAC4)
            assert check_neigh(leaf2, 100, vip(100), "local", VMAC4) is None, mode
            # the claim is reported whatever the set exports (static
            # covers the peer's routes with the set's MAC: it has none)
            expect(
                check_peer, leaf2, 100, INJ_IP, missing=[vip(100)], other_macs=[other]
            )
    finally:
        edit_ok(
            leaf2, "remove", VPLS.format(bd(100)) + "/irb/anycast[name='gw']/advertise"
        )
        stop_injector()
    expect(check_neigh, leaf2, 100, vip(100), "local", VMAC4)


def test_static_route_beats_moved_local_host():
    """h2 moved to leaf2 from a peer, so leaf2's entry for it has a
    sequence above 0. A peer's static route for h2's MAC and address with sequence 0
    still takes over, as BGP selects it: zebra installs it sticky, and
    h2's own traffic and ARP on leaf2 do not bring the local entry back,
    the same MAC included."""
    tgen = _tgen()
    leaf2, h2 = tgen.gears["leaf2"], tgen.gears["h2"]
    mac, ip = host_mac(h2), HOSTS["h2"]["ip"]
    # one more than leaf2's own, so the peer's route wins and h2 moves
    seq = (zebra_mac(leaf2, 200, mac) or {}).get("localSequence", 0) + 1
    inject(tgen, [route(mac, vni=200, static=False, seq=seq)])
    expect(check_remote_mac, leaf2, 200, mac, True)
    expect(ping, h2, vip(200))
    expect(check_mac_local, leaf2, 200, mac, irb=False)
    before = receive_state(leaf2, 200).get("local-remote-static", 0)

    reload_injector(tgen, [route(mac, ip, vni=200, static=True, seq=0)])
    expect(check_remote_mac, leaf2, 200, mac, True)
    expect(check_neigh, leaf2, 200, ip, "remote", mac)
    expect(check_fdb_remote, leaf2, mac, 200, True)
    for _ in range(3):
        h2.run("ping -c 1 -W 1 %s" % vip(200))
        leaf2.run("ip vrf exec t10 ping -c 1 -W 1 %s" % ip)
    assert check_neigh(leaf2, 200, ip, "remote", mac) is None
    assert check_remote_mac(leaf2, 200, mac, True) is None
    expect(check_refused, leaf2, 200, "local-remote-static", minimum=before + 1)
    stop_injector()
    h2.run("ip neigh flush all")


def test_default_gateway_policy_follows_the_binding():
    """bd200 reads the default gateway community as static, a peer's route
    with only the community installs sticky. With bd200 bare again (no
    IRB, no setting of its own) VNI 200 falls back to ignore and the entry
    becomes dynamic; with the bridge domain's configuration back it is
    sticky again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:54"
    set_default_gateway_community(leaf2, "as-static", vni=200)
    inject(tgen, [route(mac, vni=200, static=False, default_gateway=True)])
    expect(check_fdb_remote, leaf2, mac, 200, True)
    edits_ok(
        leaf2,
        [
            ("remove", VPLS.format(bd(200)), None),
            ("merge", ROOT, services(vpls(200))),
        ],
    )
    expect(check_fdb_remote, leaf2, mac, 200, False)
    edit_ok(leaf2, "merge", ROOT, services(vpls(200, irb_mode1(200))))
    set_default_gateway_community(leaf2, "as-static", vni=200)
    expect(check_fdb_remote, leaf2, mac, 200, True)
    set_default_gateway_community(leaf2, None, vni=200)
    expect(check_fdb_remote, leaf2, mac, 200, False)
    stop_injector()
    expect(check_std, tgen, "leaf2", only_irb=True)


def test_peer_list_follows_address_removal():
    """leaf2's anycast set gets a second address, a peer claims it with
    another MAC. Once the set drops the address the claim is no longer
    reported."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other, vip2 = "02:aa:00:00:00:55", "10.0.100.2"
    gw = VPLS.format(bd(100)) + "/irb/anycast[name='gw']"
    leaf2.cmd_raises("ip addr add %s/32 dev gw100" % vip2)
    set_leaf(leaf2, 100, "irb/anycast[name=gw]/ipv4", [vip(100), vip2])
    inject(tgen, [route(VMAC4, vip(100)), route(VMAC4, vip2), route(other, vip2)])
    expect(check_peer, leaf2, 100, INJ_IP, other_macs=[other])
    edit_ok(leaf2, "delete", gw + "/ipv4[.='%s']" % vip2)
    leaf2.cmd_raises("ip addr del %s/32 dev gw100" % vip2)
    expect(check_peer, leaf2, 100, INJ_IP, extra=[vip2])
    stop_injector()


def test_peer_list_incomplete_past_256_paths():
    """256 peer paths for leaf2's anycast MAC, leaf1's and 255 of the
    injector without the address: the injector lacks the address. One
    more and bgpd cannot report all paths, so zebra does not claim to know
    what a peer lacks, nor whether all of its routes are static."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    paths = [route(VMAC4, rd="10.20.1.9:%d" % (1000 + i)) for i in range(256)]
    inject(tgen, paths[:255])
    expect(check_peer, leaf2, 100, INJ_IP, missing=[vip(100)])
    reload_injector(tgen, paths)
    expect(check_injected, leaf2, 256)
    expect(check_peer, leaf2, 100, INJ_IP, static=None)
    assert check_peer(leaf2, 100, LEAF_LO["leaf1"], static=None) is None
    stop_injector()
    expect(check_peer, leaf2, 100, INJ_IP, present=False)


def test_peer_list_goes_with_bgpd():
    """zebra forgets what bgpd told about its paths when bgpd goes: while
    leaf2's bgpd is down no peer is listed, after its restart leaf1 is
    again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    expect(check_peer, leaf2, 100, LEAF_LO["leaf1"])
    kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
    expect(check_peer, leaf2, 100, LEAF_LO["leaf1"], present=False)
    start_router_daemons(tgen, "leaf2", ["bgpd"])
    expect(check_peer, leaf2, 100, LEAF_LO["leaf1"], count=90)


def test_released_mac_keeps_the_newer_binding():
    """A peer binds an address to the MAC of a device on leaf2, refused,
    then to another MAC, installed: each new binding has a higher sequence
    number than the one it replaces, as an address that moves to another
    MAC has (RFC 9721 section 6.1). When the device goes away, its MAC
    installs from BGP's MAC route, and zebra and the kernel keep the newer
    binding of the address: the refused route was replaced, not parked for
    later, and no BGP update follows. The other way round, the refused
    route replaces the installed one, and an ownership change of the
    replaced MAC brings only that MAC back, not its binding."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ip, dev_mac, other = "10.0.100.81", "02:aa:00:00:00:56", "02:aa:00:00:00:57"
    leaf2.cmd_raises("ip link add devz type dummy")
    leaf2.cmd_raises("ip link set devz address %s up" % dev_mac)
    refused = route(dev_mac, ip, static=False, seq=1)
    newer = route(other, ip, static=False, seq=2)
    inject(tgen, [refused])
    expect(check_neigh, leaf2, 100, ip, None)
    reload_injector(tgen, [refused, newer])
    expect(check_injected, leaf2, 2)
    expect(check_neigh, leaf2, 100, ip, "remote", other)
    leaf2.cmd_raises("ip link del devz")
    # the ownership change has run once the released MAC is in
    expect(check_remote_mac, leaf2, 100, dev_mac, True)
    assert check_neigh(leaf2, 100, ip, "remote", other) is None
    expect(check_neigh_kernel_mac, leaf2, "vlan100", ip, other)

    # the device takes the MAC again: the route of the newer binding stays
    leaf2.cmd_raises("ip link add devz type dummy")
    leaf2.cmd_raises("ip link set devz address %s up" % dev_mac)
    stop_injector()
    inject(tgen, [newer])
    expect(check_neigh, leaf2, 100, ip, "remote", other)
    reload_injector(tgen, [newer, route(dev_mac, ip, static=False, seq=3)])
    expect(check_injected, leaf2, 2)
    expect(check_neigh, leaf2, 100, ip, None)
    # the replaced MAC changes hands: its old binding stays out
    leaf2.cmd_raises("ip link add devw type dummy")
    leaf2.cmd_raises("ip link set devw address %s up" % other)
    expect(check_remote_mac, leaf2, 100, other, False)
    leaf2.cmd_raises("ip link del devw")
    expect(check_remote_mac, leaf2, 100, other, True)
    assert check_neigh(leaf2, 100, ip, None) is None
    leaf2.cmd_raises("ip link del devz")
    expect(check_neigh, leaf2, 100, ip, "remote", dev_mac)
    stop_injector()


def test_equal_sequence_numbers_bind_to_the_lower_mac():
    """A peer binds an address to two MACs with equal sequence numbers and
    keeps both. Every leaf binds it to the lower MAC, IPv4 and IPv6,
    whichever route came first, also when bgpd of one leaf starts again
    and gets the routes in an order of its own."""
    tgen = _tgen()
    leaves = [tgen.gears["leaf1"], tgen.gears["leaf2"]]
    ips = ("10.0.100.82", "2001:db8:100::82")
    low, high = "02:aa:00:00:00:5a", "02:aa:00:00:00:5b"
    routes = {
        mac: [route(mac, ip, static=False, seq=1) for ip in ips] for mac in (low, high)
    }
    to_leaf1 = EXABGP6_CONF.replace("neighbor 10.20.1.2", "neighbor 10.20.1.1")
    both = EXABGP6_CONF + to_leaf1

    def bound(mac):
        for leaf in leaves:
            for ip in ips:
                result = check_neigh(leaf, 100, ip, "remote", mac)
                if result:
                    return result
        return None

    injector_peer(leaves[0])
    try:
        for first in (high, low):
            inject(tgen, routes[first], conf=both)
            expect(bound, first)
            reload_injector(tgen, routes[low] + routes[high])
            for leaf in leaves:
                expect(check_injected, leaf, 4)
            expect(bound, low)
            holds(bound, low, seconds=3)
        kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
        start_router_daemons(tgen, "leaf2", ["bgpd"])
        expect(check_injected, leaves[1], 4, count=90)
        expect(bound, low)
        holds(bound, low, seconds=3)
    finally:
        stop_injector()
        edit_ok(leaves[0], "remove", "%s/neighbor[address='%s']" % (BGP, INJ_IP))


def test_configured_device_mac_follows_the_kernel():
    """devc has FRR configuration, so zebra keeps its interface when Linux
    deletes it. Its MAC belongs to leaf2 while the kernel has the device:
    down it still refuses a peer's route for the MAC, deleted it lets the
    route in, created again it refuses it once more, and deleted again it
    lets it in again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:58"
    config(leaf2, "configure terminal\ninterface devc\n description test")
    try:
        leaf2.cmd_raises("ip link add devc type dummy")
        leaf2.cmd_raises("ip link set devc address %s up" % mac)
        inject(tgen, [route(mac, static=False)])
        expect(check_refused, leaf2, 100, "device-mac", last={"mac": mac})
        assert check_remote_mac(leaf2, 100, mac, False) is None
        leaf2.cmd_raises("ip link set devc down")
        expect(check_remote_mac, leaf2, 100, mac, False, count=5)
        for _ in range(2):
            leaf2.cmd_raises("ip link del devc")
            expect(check_remote_mac, leaf2, 100, mac, True)
            expect(check_fdb_remote, leaf2, mac, 100, False)
            leaf2.cmd_raises("ip link add devc type dummy")
            leaf2.cmd_raises("ip link set devc address %s up" % mac)
            expect(check_remote_mac, leaf2, 100, mac, False)
            expect(check_fdb_not_on_vxlan, leaf2, mac, 100)
        leaf2.cmd_raises("ip link del devc")
        expect(check_remote_mac, leaf2, 100, mac, True)
    finally:
        stop_injector()
        leaf2.run("ip link del devc")
        config(leaf2, "configure terminal\nno interface devc")
