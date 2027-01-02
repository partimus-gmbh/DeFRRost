#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A peer's routes for the leaf's own MACs and addresses: kept by bgpd,
refused by zebra, and reported and counted.

Topology, fixtures and helpers: irb_receive_common.py.
"""

import os
import sys

import json
import re

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAF_LO,
    ROOT,
    VMAC4,
    VPLS,
    any_mac,
    bd,
    check_type2,
    edit_ok,
    expect,
    host_mac,
    ping,
    services,
    std_routes,
    unique_ip,
    unique_mac,
    vip,
    vpls,
    vpls_merge,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    H1_IP,
    INJ_IP,
    INJ_RD,
    _tgen,
    check_fdb_local,
    check_fdb_not_on_vxlan,
    check_fdb_remote,
    check_injected_paths,
    check_mac_local,
    check_mac_not_remote,
    check_neigh,
    check_neigh_kernel_mac,
    check_peer,
    check_refused,
    check_vrf_route,
    fdb_rows,
    inject,
    l3vni,
    link_mac,
    receive_state,
    reload_injector,
    route,
    route5,
    stop_injector,
    vpls_oper,
)


def test_peer_irb_routes_kept_by_bgp():
    """leaf2's bgpd keeps all of leaf1's IRB routes, the anycast ones whose
    MAC leaf2 owns too included."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    routes = std_routes("leaf1")
    for vni in (100, 200):
        expect(check_type2, leaf2, leaf1, vni, routes[vni])


def test_remote_mac_told_with_its_vlan():
    """zebra sets the bridge's entry of a remote MAC in the access VLAN of
    the MAC's VNI, logs it with that VLAN, and takes the kernel's word about
    the entry for that VLAN: an entry that somebody deletes is there again.
    The leaves have one VXLAN device for all VNIs, where that VLAN is the
    VNI's and not the device's. VNI 5030 is carried on VLAN 30 for this
    test, so a VNI taken for the VLAN fails too: on leaf2, leaf1's MAC in
    VNI 5030 has VLAN 30 alone, leaf1's unique MAC of bridge domain 100 has
    VLAN 100 alone. Both leaves declare bridge domain bd5030 for the test."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    vni, vid, mac30 = 5030, 30, "02:be:ef:00:01:1e"
    want = {mac30: str(vid), unique_mac("leaf1", 100): "100"}

    def unmap(leaf):
        if leaf is leaf1:
            leaf.cmd(
                "bridge fdb del %s dev leaf1-eth1 master static vlan %d" % (mac30, vid)
            )
            leaf.cmd("bridge vlan del vid %d dev leaf1-eth1" % vid)
        leaf.cmd("bridge vlan del vid %d dev vxlan0" % vid)
        leaf.cmd("bridge vlan del vid %d dev bridge self" % vid)
        edit_ok(leaf, "remove", VPLS.format(bd(vni)))

    def vni_up(leaf):
        out = json.loads(leaf.vtysh_cmd("show evpn vni %d json" % vni) or "{}")
        if out.get("vni") == vni:
            return None
        return "%s: no VNI %d yet: %s" % (leaf.name, vni, out)

    def check():
        with open(os.path.join(leaf2.gearlogdir, "zebra.log")) as f:
            got = re.findall(r"bridge row of MAC (\S+) VLAN (\d+) on", f.read())
        for mac, v in want.items():
            vids = sorted({g[1] for g in got if g[0] == mac})
            if not vids:
                return "no entry of %s set yet" % mac
            if vids != [v]:
                return "%s set in VLANs %s, expected only %s" % (mac, vids, v)
            vids = [str(e["vlan"]) for e in fdb_rows(leaf2, mac) if "vlan" in e]
            if vids != [v]:
                return "the kernel has %s in VLANs %s, expected %s" % (mac, vids, v)
        return None

    try:
        for leaf in (leaf1, leaf2):
            edit_ok(leaf, "merge", ROOT, services(vpls(vni)))
            leaf.cmd_raises("bridge vlan add vid %d dev vxlan0" % vid)
            leaf.cmd_raises(
                "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vid, vni)
            )
            leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % vid)
        for leaf in (leaf1, leaf2):
            expect(vni_up, leaf)
        leaf1.cmd_raises("bridge vlan add vid %d dev leaf1-eth1" % vid)
        leaf1.cmd_raises(
            "bridge fdb add %s dev leaf1-eth1 master static vlan %d" % (mac30, vid)
        )
        expect(check)
        for mac, v in want.items():
            leaf2.cmd_raises("bridge fdb del %s dev vxlan0 master vlan %s" % (mac, v))
        expect(check)
    finally:
        for leaf in (leaf1, leaf2):
            unmap(leaf)


def test_peer_anycast_routes_stay_local():
    """leaf1's anycast routes do not move leaf2's anycast entries: the MAC
    and the address stay local IRB entries, the bridge keeps the MAC."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    for vni, mac in ((100, VMAC4), (200, any_mac(200))):
        expect(check_mac_local, leaf2, vni, mac)
        expect(check_neigh, leaf2, vni, vip(vni), "local", mac)
        assert check_fdb_not_on_vxlan(leaf2, mac, vni) is None


def test_injected_device_mac_refused():
    """A peer's routes for the MACs of leaf2's bridge and host port, static
    or not, never install: the bridge keeps its local FDB entries, zebra
    has no remote entry."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    br_mac = link_mac(leaf2, "bridge")
    port_mac = link_mac(leaf2, "leaf2-eth1")
    inject(
        tgen,
        [
            route(br_mac, vni=100),
            route(br_mac, "10.0.100.97", vni=100, static=False),
            route(port_mac, vni=200, static=False),
        ],
    )
    expect(check_mac_not_remote, leaf2, 100, br_mac, count=5)
    expect(check_mac_not_remote, leaf2, 200, port_mac, count=5)
    expect(check_neigh, leaf2, 100, "10.0.100.97", None, count=5)
    assert check_fdb_not_on_vxlan(leaf2, br_mac, 100) is None
    assert check_fdb_not_on_vxlan(leaf2, port_mac, 200) is None
    assert check_fdb_local(leaf2, br_mac, 100) is None
    assert check_fdb_local(leaf2, port_mac, 200) is None


def test_injected_unique_mac_refused():
    """A peer's route for leaf2's unique MAC with another address installs
    nothing: the MAC stays leaf2's, the address gets no neighbor."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    umac = unique_mac("leaf2", 100)
    inject(tgen, [route(umac, "10.0.100.99"), route(umac)])
    expect(check_mac_local, leaf2, 100, umac, count=5)
    expect(check_neigh, leaf2, 100, "10.0.100.99", None, count=5)
    expect(check_neigh, leaf2, 100, unique_ip("leaf2", 100), "local", umac, count=5)
    assert check_fdb_not_on_vxlan(leaf2, umac, 100) is None


def test_injected_anycast_mac_variants_not_installed():
    """A peer's routes for the anycast MAC with an address the set lacks,
    without the static flag, with the Default Gateway community or as a
    MAC-only route install nothing: the anycast entries stay local."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(
        tgen,
        [
            route(VMAC4, "10.0.100.98"),
            route(VMAC4, vip(100), static=False),
            route(
                VMAC4, vip(100), static=False, default_gateway=True, rd=INJ_RD % 1100
            ),
            route(VMAC4, static=False),
        ],
    )
    expect(check_mac_local, leaf2, 100, VMAC4, count=5)
    expect(check_neigh, leaf2, 100, "10.0.100.98", None, count=5)
    expect(check_neigh, leaf2, 100, vip(100), "local", VMAC4, count=5)
    assert check_fdb_not_on_vxlan(leaf2, VMAC4, 100) is None


def test_injected_claim_of_anycast_ip_ignored():
    """A peer's static route for the anycast address with another MAC never
    moves the address: it stays on the local anycast MAC."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other = "02:aa:00:00:00:03"
    inject(tgen, [route(other, vip(100)), route(other, vip(200), vni=200)])
    expect(check_neigh, leaf2, 100, vip(100), "local", VMAC4, count=5)
    expect(check_neigh, leaf2, 200, vip(200), "local", any_mac(200), count=5)
    stop_injector()


def test_remote_static_flag_change_in_place():
    """A peer's route that loses the static flag on the same session makes
    the MAC dynamic in the bridge, getting the flag back makes it static
    again. The kernel keeps a sticky entry sticky on a plain replace."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, ip = "02:aa:00:00:00:07", "10.0.100.93"
    inject(tgen, [route(mac, ip)])
    expect(check_fdb_remote, leaf2, mac, 100, True)

    reload_injector(tgen, [route(mac, ip, static=False, seq=1)])
    expect(check_injected_paths, leaf2, INJ_RD % 100, {mac: False})
    expect(check_fdb_remote, leaf2, mac, 100, False)

    reload_injector(tgen, [route(mac, ip, seq=2)])
    expect(check_injected_paths, leaf2, INJ_RD % 100, {mac: True})
    expect(check_fdb_remote, leaf2, mac, 100, True)
    stop_injector()


def test_remote_static_address_wins_over_local_host():
    """leaf2 configures h1's address as a unique address: its static route
    beats leaf1's learned neighbor for h1, leaf1 stops advertising h1's
    MAC/IP and resolves the address to leaf2. h1 announcing itself again
    does not bring the local neighbor back. A kernel binding of the
    address on leaf1, to h1's MAC or to leaf1's own unique MAC, is refused
    for its own reason, and vlan100 gets leaf2's binding back either way."""
    tgen = _tgen()
    leaf1, leaf2, spine = tgen.gears["leaf1"], tgen.gears["leaf2"], tgen.gears["spine"]
    h1 = tgen.gears["h1"]
    h1mac = host_mac(h1)

    expect(ping, leaf1, H1_IP, vrf="t10")
    expect(check_type2, spine, leaf1, 100, [(h1mac, H1_IP)], static=False)

    unique = {"irb": {"unique": {"ipv4": {"address": [H1_IP + "/24"]}}}}
    leaf2.cmd_raises("ip addr add %s/24 dev vlan100" % H1_IP)
    edit_ok(leaf2, "merge", ROOT, vpls_merge(100, unique))
    umac = unique_mac("leaf2", 100)
    expect(check_type2, spine, leaf2, 100, [(umac, H1_IP)])
    expect(check_type2, spine, leaf1, 100, absent=[(h1mac, H1_IP)])
    expect(check_neigh, leaf1, 100, H1_IP, "remote", umac)

    # h1 talks to leaf1's unique address: ARP with h1's address as sender
    for _ in range(3):
        h1.run("ping -c 1 -W 1 %s" % unique_ip("leaf1", 100))
    assert check_type2(spine, leaf1, 100, absent=[(h1mac, H1_IP)]) is None
    assert check_neigh(leaf1, 100, H1_IP, "remote", umac) is None

    # the kernel itself binds the address on leaf1, permanent: it never
    # resolves the address again by itself, only zebra puts leaf2's back
    for claim, reason in (
        (h1mac, "local-remote-static"),
        (unique_mac("leaf1", 100), "local-irb-mac"),
    ):
        before = receive_state(leaf1, 100).get(reason, 0)
        leaf1.cmd_raises(
            "ip neigh replace %s lladdr %s dev vlan100 nud permanent" % (H1_IP, claim)
        )
        expect(check_refused, leaf1, 100, reason, minimum=before + 1)
        expect(check_neigh_kernel_mac, leaf1, "vlan100", H1_IP, umac)
        assert check_neigh(leaf1, 100, H1_IP, "remote", umac) is None
        assert check_type2(spine, leaf1, 100, absent=[(h1mac, H1_IP)]) is None

    path = ROOT + ("/vpls[name='bd100']/irb/unique/ipv4/address[.='%s/24']" % H1_IP)
    edit_ok(leaf2, "delete", path)
    leaf2.cmd_raises("ip addr del %s/24 dev vlan100" % H1_IP)
    expect(check_type2, spine, leaf2, 100, absent=[(umac, H1_IP)])
    expect(ping, leaf1, H1_IP, vrf="t10")
    expect(check_type2, spine, leaf1, 100, [(h1mac, H1_IP)], static=False)


def test_router_mac_of_local_interface_not_imported():
    """leaf2 never imports a peer's route whose router MAC is one of its own
    interface MACs into the VRF. A route whose router MAC becomes local
    leaves the VRF, and comes back once the MAC is gone again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    l3vni(leaf2)
    other = "02:aa:00:00:00:44"
    inject(
        tgen,
        [
            route5("192.0.2.0/24", other),
            route5("198.51.100.0/24", link_mac(leaf2, "bridge")),
        ],
    )
    expect(check_vrf_route, leaf2, "192.0.2.0/24")
    assert check_vrf_route(leaf2, "198.51.100.0/24", present=False) is None

    leaf2.cmd_raises("ip link add rmacx type dummy")
    leaf2.cmd_raises("ip link set rmacx address %s up" % other)
    expect(check_vrf_route, leaf2, "192.0.2.0/24", present=False)
    leaf2.cmd_raises("ip link del rmacx")
    expect(check_vrf_route, leaf2, "192.0.2.0/24")
    assert check_vrf_route(leaf2, "198.51.100.0/24", present=False) is None
    stop_injector()


def test_anycast_peers_listed():
    """Each leaf lists the other as peer of both anycast sets, static and
    with the same addresses, and nothing claims its unique MAC."""
    tgen = _tgen()
    for name, peer in (("leaf1", "leaf2"), ("leaf2", "leaf1")):
        leaf = tgen.gears[name]
        for vni in (100, 200):
            expect(check_peer, leaf, vni, LEAF_LO[peer])
        assert "conflict" not in vpls_oper(leaf, 100).get("irb", {}).get("unique", {})


def test_unique_mac_conflict_reported():
    """A peer's route for leaf2's unique MAC lists the peer as conflict of
    the unique set and counts as unique-mac refusal."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    umac = unique_mac("leaf2", 100)
    inject(tgen, [route(umac, "10.0.100.99")])

    def conflict():
        u = vpls_oper(leaf2, 100).get("irb", {}).get("unique", {})
        c = {e["vtep"]: e for e in u.get("conflict", [])}
        want = {"vtep": INJ_IP, "address": ["10.0.100.99"]}
        return None if c.get(INJ_IP) == want else "conflicts %s" % c

    expect(conflict)
    expect(
        check_refused,
        leaf2,
        100,
        "unique-mac",
        last={
            "reason": "unique-mac",
            "mac": umac,
            "vtep": INJ_IP,
            "address": "10.0.100.99",
        },
    )
    stop_injector()


def test_address_claims_reported():
    """A peer advertising an anycast address or a unique address of leaf2
    with another MAC shows up with that MAC: as peer of the anycast set,
    lacking the address with the set's MAC, and as conflict of the unique
    set. Each new claim counts as irb-address refusal, although bgpd keeps
    the local route as best and zebra is never asked to install the claim."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other, other2 = "02:aa:00:00:00:0c", "02:aa:00:00:00:0d"
    uip = unique_ip("leaf2", 100)
    before = receive_state(leaf2, 100).get("irb-address", 0)
    inject(tgen, [route(other, vip(100)), route(other2, uip)])
    expect(check_peer, leaf2, 100, INJ_IP, missing=[vip(100)], other_macs=[other])

    def conflict():
        u = vpls_oper(leaf2, 100).get("irb", {}).get("unique", {})
        c = {e["vtep"]: e for e in u.get("conflict", [])}
        want = {"vtep": INJ_IP, "address": [uip], "other-mac": [other2]}
        return None if c.get(INJ_IP) == want else "conflicts %s" % c

    expect(conflict)
    expect(check_refused, leaf2, 100, "irb-address", minimum=before + 2)
    stop_injector()
    expect(check_peer, leaf2, 100, INJ_IP, present=False)


def test_refusals_counted():
    """The earlier refusals are counted per reason: device MACs and the
    claim of an IRB address by a peer on leaf2, the local host that lost
    its address to leaf2's static route on leaf1."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    expect(check_refused, leaf2, 100, "device-mac")
    expect(check_refused, leaf2, 200, "device-mac")
    expect(check_refused, leaf2, 100, "irb-address")
    expect(check_refused, leaf2, 200, "irb-address")
    expect(check_refused, leaf1, 100, "local-remote-static")
