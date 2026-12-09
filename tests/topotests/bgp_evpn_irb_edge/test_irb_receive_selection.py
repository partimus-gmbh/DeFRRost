#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra follows BGP's selection of a MAC and an address, also to a lower
sequence number, and holds that go with their VNI.

Topology, fixtures and helpers: irb_receive_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAF_LO,
    ROOT,
    VMAC4,
    VMAC6,
    VPLS,
    add_macvlan,
    bd,
    check_std,
    check_type2,
    config,
    edit_ok,
    keep_bgp,
    expect,
    holds,
    irb_mode2,
    services,
    std_services,
    unique_ip6,
    vip,
    vni_map,
    vpls,
    zebra_mac,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    INJ_IP,
    VTEP_B,
    _tgen,
    anycast_peers,
    check_injected,
    check_mac_vtep,
    check_neigh_vtep,
    check_peer,
    check_remote_mac,
    inject,
    receive_state,
    reload_injector,
    route,
    stop_injector,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


# its run-time configuration is classic BGP text
CLASSIC_BGPD = True


def test_refused_mac_follows_bgp_selection():
    """A device on leaf2 has the MAC, BGP's best route for it comes from
    VTEP A with sequence 5, refused. A withdraws, BGP selects the route of
    VTEP B with sequence 2. Once the device goes, zebra installs B's route:
    it is BGP's selection, A's is gone."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, vtep_b = "02:aa:00:00:00:5e", "10.20.1.98"
    a = route(mac, static=False, seq=5, rd="10.20.1.9:1100")
    b = dict(route(mac, static=False, seq=2, rd="10.20.1.9:1101"), nexthop=vtep_b)
    leaf2.cmd_raises("ip link add devs type dummy")
    leaf2.cmd_raises("ip link set devs address %s up" % mac)
    try:
        inject(tgen, [a, b])
        expect(check_remote_mac, leaf2, 100, mac, False)
        reload_injector(tgen, [b])
        expect(check_injected, leaf2, 1)
        leaf2.cmd_raises("ip link del devs")

        def from_b():
            m = zebra_mac(leaf2, 100, mac) or {}
            if m.get("type") == "remote" and m.get("remoteVtep") == vtep_b:
                return None
            return "leaf2 vni 100 %s: %s, expected remote from %s" % (mac, m, vtep_b)

        expect(from_b)
    finally:
        stop_injector()
        leaf2.run("ip link del devs")


def test_mac_follows_bgp_to_a_lower_sequence():
    """BGP's best route for a MAC comes from VTEP A with sequence 5, VTEP B
    has one with sequence 2. A withdraws: BGP selects B's route, zebra and
    the kernel move the MAC to B. B withdraws: the MAC is gone."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:60"
    a = route(mac, static=False, seq=5, rd="10.20.1.9:1100")
    b = dict(route(mac, static=False, seq=2, rd="10.20.1.9:1101"), nexthop=VTEP_B)
    try:
        inject(tgen, [a, b])
        expect(check_mac_vtep, leaf2, 100, mac, INJ_IP)
        reload_injector(tgen, [b])
        expect(check_injected, leaf2, 1)
        expect(check_mac_vtep, leaf2, 100, mac, VTEP_B)
        reload_injector(tgen, [])
        expect(check_injected, leaf2, 0)
        expect(check_mac_vtep, leaf2, 100, mac, None)
    finally:
        stop_injector()


def test_address_follows_bgp_to_a_lower_sequence():
    """An address is bound to MAC A with sequence 5 by VTEP A. A binding to
    MAC B with sequence 2 by VTEP B comes later: BGP keeps A, B's route is
    newer but has the lower sequence. A withdraws: BGP selects B, zebra and
    the kernel move the address to B. A comes back and takes over again. B
    withdraws while A is installed: A stays. A withdraws: zebra and the
    kernel have no binding left."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ip, mac_a, mac_b = "10.0.100.81", "02:aa:00:00:00:61", "02:aa:00:00:00:62"
    a = route(mac_a, ip, static=False, seq=5, rd="10.20.1.9:1100")
    b = dict(route(mac_b, ip, static=False, seq=2, rd="10.20.1.9:1101"), nexthop=VTEP_B)
    try:
        inject(tgen, [a])
        expect(check_neigh_vtep, leaf2, 100, ip, mac_a, INJ_IP)
        reload_injector(tgen, [a, b])
        expect(check_injected, leaf2, 2)
        # the lower sequence does not take over
        holds(check_neigh_vtep, leaf2, 100, ip, mac_a, INJ_IP, seconds=5)
        reload_injector(tgen, [b])
        expect(check_injected, leaf2, 1)
        expect(check_neigh_vtep, leaf2, 100, ip, mac_b, VTEP_B)
        reload_injector(tgen, [a, b])
        expect(check_injected, leaf2, 2)
        expect(check_neigh_vtep, leaf2, 100, ip, mac_a, INJ_IP)
        reload_injector(tgen, [a])
        expect(check_injected, leaf2, 1)
        # a withdrawal of the other binding does not take A out
        holds(check_neigh_vtep, leaf2, 100, ip, mac_a, INJ_IP, seconds=5)
        reload_injector(tgen, [])
        expect(check_injected, leaf2, 0)
        expect(check_neigh_vtep, leaf2, 100, ip, None, None)
    finally:
        stop_injector()


def test_vni_back_without_old_holds():
    """VNI 100 is configured in leaf2's bgpd. It leaves the kernel, its
    anycast set goes while it is away, and it comes back: bgpd no longer
    holds the set's MAC, so a peer's claim of the old address with another
    MAC is no longer reported to zebra nor counted."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other = "02:aa:00:00:00:5f"
    config(
        leaf2,
        "configure terminal\nrouter bgp 65000\n address-family l2vpn evpn\n  vni 100",
    )
    gw = VPLS.format(bd(100)) + "/irb/anycast[name='gw']"

    def live(want):
        """bgpd keeps the configured VNI 100 with its RD, in the kernel
        (want True) or not (want False). A VNI bgpd lost or made anew
        has no old holds, it must not pass for the one that left."""
        out = leaf2.vtysh_cmd("show bgp l2vpn evpn vni 100 json", isjson=True)
        if str(out.get("vni")) != "100" or not out.get("rd"):
            return "leaf2 bgpd has no VNI 100 with an RD: %s" % out
        if out.get("inKernel") != ("True" if want else "False"):
            return "leaf2 bgpd VNI 100 inKernel %s: %s" % (out.get("inKernel"), out)
        return None

    def claim_in_vni():
        """The peer's route of the old address with the other MAC is in
        VNI 100's table, where bgpd would report the claim to zebra."""
        out = leaf2.vtysh_cmd(
            "show bgp l2vpn evpn route vni 100 mac %s ip %s json" % (other, vip(100)),
            isjson=True,
        )
        for path in out.get("paths", []):
            for p in path:
                if p.get("peer", {}).get("peerId") == INJ_IP:
                    return None
        return "leaf2 VNI 100 has no route of %s from %s: %s" % (other, INJ_IP, out)

    try:
        expect(check_peer, leaf2, 100, LEAF_LO["leaf1"])
        vni_map(leaf2, 100, add=False)
        expect(live, False)
        edit_ok(leaf2, "delete", gw)
        vni_map(leaf2, 100)
        expect(live, True)
        expect(check_type2, tgen.gears["spine"], leaf2, 100, absent=[(VMAC4, vip(100))])
        before = receive_state(leaf2, 100).get("irb-address")
        assert before is not None, receive_state(leaf2, 100)
        inject(tgen, [route(other, vip(100))])
        expect(claim_in_vni)

        def not_counted():
            state = receive_state(leaf2, 100)
            if state.get("irb-address") == before:
                return None
            return "claim of an address of a set gone counted: %s" % state

        # a bgpd still holding the MAC reports the claim right away
        holds(not_counted, seconds=5)
    finally:
        stop_injector()
        edit_ok(leaf2, "merge", ROOT, std_services("leaf2"))
        config(
            leaf2,
            "configure terminal\nrouter bgp 65000\n address-family l2vpn evpn\n  no vni 100",
        )
        expect(check_std, tgen, "leaf2", only_irb=True, count=60)


def test_peer_list_follows_more_than_909_held_addresses():
    """leaf2's anycast set holds 1000 IPv6 addresses with its IPv6 MAC, on
    macvlan gw100v6: more than one HOLD message carries (909 would fill
    16 KiB). A peer's claim of the last one with another MAC is reported."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other = "02:aa:00:00:00:61"
    addrs = ["2001:db8:100::%x" % (0x1000 + i) for i in range(1000)]
    add_macvlan(leaf2, "gw100v6", "vlan100", VMAC6)
    leaf2.cmd_raises(
        "ip -batch - <<'EOF'\n%s\nEOF"
        % "\n".join("addr add %s/128 dev gw100v6 nodad" % a for a in addrs)
    )
    try:
        # IPv6 anycast addresses need a unique IPv6 address on the SVI
        uip6 = unique_ip6("leaf2", 100)
        leaf2.cmd_raises("ip addr add %s/64 dev vlan100 nodad" % uip6)
        # 100 per edit, a merge adds them: more is too long for a vtysh line
        for i in range(0, len(addrs), 100):
            irb = irb_mode2("leaf2", 100, ipv6={"address": addrs[i : i + 100]})
            irb["unique"]["ipv6"] = {"address": [uip6 + "/64"]}
            edit_ok(leaf2, "merge", ROOT, services(vpls(100, irb)))
        inject(tgen, [route(other, addrs[-1])])

        def all_held():
            out = leaf2.vtysh_cmd("show evpn arp-cache vni 100 ip %s json" % addrs[-1])
            return None if VMAC6 in out else "%s not held: %s" % (addrs[-1], out)

        expect(all_held, count=60)

        def claim_reported():
            p = anycast_peers(leaf2, 100).get(INJ_IP, {})
            if other in p.get("other-mac", []):
                return None
            return "leaf2 bd100: peer %s is %s" % (INJ_IP, p)

        expect(claim_reported, count=60)
    finally:
        stop_injector()
        edit_ok(leaf2, "replace", ROOT, keep_bgp(leaf2, std_services("leaf2")))
        leaf2.run("ip link del gw100v6")
        leaf2.run("ip addr del %s/64 dev vlan100" % unique_ip6("leaf2", 100))
        expect(check_std, tgen, "leaf2", only_irb=True, count=60)
