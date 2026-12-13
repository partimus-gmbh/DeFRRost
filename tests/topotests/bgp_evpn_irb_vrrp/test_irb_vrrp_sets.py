#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A redundancy-mode vrrp set next to other sets in its bridge domain, vrrpd
on both gateways. The vrrp set gw (group-id 2, IPv4 and IPv6) has gw1 at
priority 150 (master) and gw2 at 100. h1 behind gw1, h2 behind gw2, h3
behind leaf3, h4 behind leaf3 in the routed bridge domain (VNI 200). A
request a gateway routes reaches h4 with the MAC of that gateway's SVI
vlan200 as source.

Matrix:
- Next to an all-active set aa (auto-mac-id 10, on macvlan aa100 of both
  gateways) and an external-vrrp set ex (auto-mac-id 20, macvlan ex100 on
  both gateways, its address only on gw2's): through a VRRP failover of gw
  to gw2 and back, aa stays advertised and delivered on both gateways, ex
  stays advertised by gw2 alone and held off on gw1, and every host reaches
  each set's address.
- Two vrrp sets for load sharing: gw and gwb (group-id 3, IPv4, gw2 at
  150 is its master). Each gateway serves the set it is master of and
  routes for it. gw moved to gw2 by priority: gw2 serves both, gw1 holds
  both, and back.
- gwb with vrrp/ipv4/version 2 next to gw at version 3: on the wire group
  2 speaks version 3 in both families and group 3 version 2. gwb's master
  moved to gw1 by priority and back, gw stays with gw1 and both keep their
  versions.
- gw and gwb exchange their group-ids in one commit, the devices of each
  group there: both elect at their new group-id, and back. gwb removed in
  the commit in which gw takes its group-id: gw elects at it.
- The SVI under the set gw, which no configuration names, deleted on the
  master gw1 and, in a second case, on the backup gw2: vrrpd keeps
  running, the set names why it does not serve, the other gateway serves,
  and once the SVI is made again gw1 is master again.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from vrrp_common import (
    GATEWAYS,
    HOSTS,
    ROOT,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VNI,
    VRRP_MODE,
    VrrpCapture,
    access_port,
    adver_tx,
    add_macvlan,
    addr,
    check_delivery,
    check_master,
    check_remote_mac,
    check_role,
    check_set_state,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    irb_routed,
    irb_vrrp,
    local_fdb,
    node_dataplane,
    start,
    unique_mac,
    vip,
    vrrp_oper,
    vrrp_devices,
    vrrp_set,
    vrrpd_router,
)
from irb_edge_common import echo_routers, holds, keep_bgp, ping, services, vpls

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
H4 = ROUTED_HOST["h4"]["ip"]
USERS = ("h1", "h2", "h3")

# the all-active set aa
AA_ID = 10
AA_MAC = "00:00:5e:00:01:%02x" % AA_ID
AA_DEV = "aa%d" % VNI
AA_IP = "10.0.%d.2" % VNI
# the external-vrrp set ex, its address on EX_HOLDER only
EX_ID = 20
EX_MAC = "00:00:5e:00:01:%02x" % EX_ID
EX_DEV = "ex%d" % VNI
EX_IP = "10.0.%d.4" % VNI
EX_HOLDER = "gw2"
# the second vrrp set gwb
GROUP_B = 3
MAC_B = "00:00:5e:00:01:%02x" % GROUP_B
DEV_B = "vr%db" % VNI
VIP_B = "10.0.%d.3" % VNI
PRIORITY_B = {"gw1": 100, "gw2": 150}


def dataplane(node):
    if node.name not in GATEWAYS:
        node_dataplane(node)
        access_port(node, "leaf3-eth2", ROUTED_VNI)
        return
    gateway_dataplane(node)
    aa = add_macvlan(node, AA_DEV, SVI, AA_MAC, mode=VRRP_MODE)
    addr(node, aa, AA_IP + "/32")
    local_fdb(node, AA_MAC, VNI)
    ex = add_macvlan(node, EX_DEV, SVI, EX_MAC, mode=VRRP_MODE)
    if node.name == EX_HOLDER:
        addr(node, ex, EX_IP + "/32")
    b = add_macvlan(node, DEV_B, SVI, MAC_B, mode=VRRP_MODE)
    addr(node, b, VIP_B + "/32")


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS, hosts=dict(HOSTS, **ROUTED_HOST))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


AA_SET = {"name": "aa", "auto-mac-id": AA_ID, "ipv4": [AA_IP]}
EX_SET = {
    "name": "ex",
    "redundancy-mode": "external-vrrp",
    "auto-mac-id": EX_ID,
    "ipv4": [EX_IP],
}


def set_b(gw, priority=None, vrrp=None):
    return vrrp_set(
        dict(
            {"group-id": GROUP_B, "priority": priority or PRIORITY_B[gw]},
            **(vrrp or {})
        ),
        name="gwb",
        v6=False,
        ipv4=[VIP_B],
    )


def configure(tgen, gw, others=(), priority=None):
    """The whole frr-services configuration of gw in one commit: the vrrp
    set gw at priority (gw's own unless given), then the sets others."""
    node = tgen.gears[gw]
    sets = [vrrp_set({"priority": priority or PRIORITY[gw]})] + list(others)
    edit_ok(
        node,
        "replace",
        ROOT,
        keep_bgp(
            node,
            services(vpls(VNI, irb_vrrp(gw, sets=sets)), vpls(200, irb_routed(gw))),
        ),
    )


def check_routed_by(tgen, src, gateway, master):
    """src's requests to h4 through gateway (an address of a set) reach h4
    routed by master only."""
    host = tgen.gears[src]
    host.cmd_raises("ip route replace %s/32 via %s" % (H4, gateway))
    try:
        expect(ping, host, H4)
        got = echo_routers(tgen, src, H4, "h4")
    finally:
        host.cmd_raises("ip route del %s/32" % H4)
    other = [gw for gw in GATEWAYS if gw != master][0]
    assert not got.get(unique_mac(other, ROUTED_VNI)), "%s via %s: %s routed %s" % (
        src,
        gateway,
        other,
        got,
    )
    assert got.get(unique_mac(master, ROUTED_VNI)), "%s via %s: %s routed none %s" % (
        src,
        gateway,
        master,
        got,
    )


def check_reach(tgen, addresses):
    "Every host reaches every address of addresses."
    for h in USERS:
        for a in addresses:
            r = ping(tgen.gears[h], a)
            if r:
                return "%s -> %s: %s" % (h, a, r)
    return None


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


#
# next to an all-active and an external-vrrp set
#

# what each gateway advertises of aa and ex, beside the vrrp set
MIXED = {"gw1": {VNI: [AA_MAC]}, "gw2": {VNI: [AA_MAC, EX_MAC]}}


def check_others(tgen):
    """aa is advertised and delivered on both gateways, ex is advertised
    and delivered by EX_HOLDER and held off on the other gateway, which
    has the holder's route of ex's MAC."""
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        r = check_set_state(node, VNI, "advertised", "anycast", "aa")
        if r:
            return r
        holder = gw == EX_HOLDER
        r = check_set_state(
            node, VNI, "advertised" if holder else "standby", "anycast", "ex"
        )
        if r:
            return r
        r = check_delivery(node, EX_MAC, holder)
        if r:
            return r
        if not holder:
            r = check_remote_mac(node, EX_MAC, EX_HOLDER)
            if r:
                return r
    return None


def test_next_to_all_active_and_external_vrrp():
    """gw, aa and ex in one bridge domain. gw1 master of gw: aa on both
    gateways, ex on gw2 alone, every host reaches all three addresses. gw1
    at a priority below gw2's: gw moves to gw2, aa and ex stay as they
    are. Back at its priority: gw returns to gw1, aa and ex again unchanged."""
    tgen = _tgen()
    addresses = (vip(VNI), AA_IP, EX_IP)
    for gw in GATEWAYS:
        configure(tgen, gw, others=(AA_SET, EX_SET))
    for master, priority in (("gw1", None), ("gw2", 50), ("gw1", None)):
        configure(tgen, "gw1", others=(AA_SET, EX_SET), priority=priority)
        expect(check_master, tgen, master, extra=MIXED, count=60)
        expect(check_others, tgen)
        expect(check_reach, tgen, addresses)
        check_routed_by(tgen, "h3", vip(VNI), master)


#
# two vrrp sets for load sharing
#


def check_set_b(tgen, master):
    """gwb's IPv4 instance is master on master and backup on the other
    gateway, in vrrpd and in zebra's oper state; master serves its MAC, the
    other holds it off and has master's route of it."""
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        want = "master" if gw == master else "backup"
        status = (vrrpd_router(node, vrid=GROUP_B) or {}).get("v4", {}).get("status")
        state = vrrp_oper(node, name="gwb").get("ipv4-state")
        if status != want.capitalize() or state != want:
            return "%s gwb: vrrpd %s, zebra %s, expected %s" % (gw, status, state, want)
        r = check_delivery(node, MAC_B, gw == master)
        if r:
            return r
        if gw != master:
            r = check_remote_mac(node, MAC_B, master)
            if r:
                return r
    return None


def extra_b(master):
    return {master: {VNI: [MAC_B]}}


def test_two_sets_load_sharing():
    """gw with gw1 as master, gwb with gw2: each gateway serves one set and
    routes the requests sent through its address. gw1 at a priority below
    gw2's for gw: gw2 serves both and routes both, gw1 holds both. Back
    at its priority: shared again."""
    tgen = _tgen()
    for gw in GATEWAYS:
        configure(tgen, gw, others=[set_b(gw)])
    for master, priority in (("gw1", None), ("gw2", 50), ("gw1", None)):
        configure(tgen, "gw1", others=[set_b("gw1")], priority=priority)
        expect(check_master, tgen, master, extra=extra_b("gw2"), count=60)
        expect(check_set_b, tgen, "gw2")
        check_routed_by(tgen, "h3", vip(VNI), master)
        check_routed_by(tgen, "h3", VIP_B, "gw2")


#
# IPv4 version 2 next to version 3
#


def versions(tgen):
    """{(vrid, family): {version, ...}} of the advertisements on h1 while
    the gateways send four more of each family of group 2."""
    before = {fam: adver_tx(tgen, fam) for fam in ("ipv4", "ipv6")}
    cap = VrrpCapture(tgen.gears["h1"], "h1-eth0")

    def sent():
        for fam, n in before.items():
            if adver_tx(tgen, fam) < n + 4:
                return "%s: %d sent" % (fam, adver_tx(tgen, fam) - n)
        return None

    try:
        expect(sent, count=30)
    finally:
        adverts = cap.stop()
    out = {}
    for a in adverts:
        out.setdefault((a["vrid"], a["family"]), set()).add(a["version"])
    return out


WANT_VERSIONS = {(2, "ipv4"): {3}, (2, "ipv6"): {3}, (GROUP_B, "ipv4"): {2}}


def test_version2_next_to_version3():
    """gwb at vrrp/ipv4/version 2, gw at 3: each group speaks its version
    on the wire and elects its master. gwb moved to gw1 by priority and
    back: gw stays with gw1, and the versions do not change."""
    tgen = _tgen()
    v2 = {"ipv4": {"version": "2"}}
    for master, priority in (("gw2", None), ("gw1", 50), ("gw2", None)):
        for gw in GATEWAYS:
            prio = priority if gw == "gw2" else None
            configure(tgen, gw, others=[set_b(gw, prio, v2)])
        expect(check_master, tgen, "gw1", extra=extra_b(master), count=60)
        expect(check_set_b, tgen, master)
        got = versions(tgen)
        assert got == WANT_VERSIONS, "versions %s, expected %s" % (got, WANT_VERSIONS)
        check_routed_by(tgen, "h3", VIP_B, master)


#
# group ids that change hands in one commit
#

# the IPv6 device of group GROUP_B, for the set gw at that group
DEV_B6 = "vr%dbv6" % VNI
MAC_B6 = "00:00:5e:00:02:%02x" % GROUP_B


def configure_sets(tgen, gw, sets):
    "The whole frr-services configuration of gw in one commit, with sets."
    node = tgen.gears[gw]
    edit_ok(
        node,
        "replace",
        ROOT,
        keep_bgp(
            node,
            services(vpls(VNI, irb_vrrp(gw, sets=sets)), vpls(200, irb_routed(gw))),
        ),
    )


def check_groups(tgen, want):
    """Each set of want ({name: (group-id, master, families)}) has its
    virtual router at its group-id on both gateways, master on master and
    backup on the other, in vrrpd and in zebra's oper state."""
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        for name, (vrid, master, families) in want.items():
            role = "master" if gw == master else "backup"
            vr = vrrpd_router(node, vrid=vrid) or {}
            oper = vrrp_oper(node, name=name)
            for fam in families:
                status = vr.get("v4" if fam == "ipv4" else "v6", {}).get("status")
                state = oper.get("%s-state" % fam)
                if status != role.capitalize() or state != role:
                    return "%s %s group %d %s: vrrpd %s, zebra %s, expected %s (%s)" % (
                        gw,
                        name,
                        vrid,
                        fam,
                        status,
                        state,
                        role,
                        oper.get("state-detail"),
                    )
    return None


def gw_at(gw, vrid):
    return vrrp_set({"group-id": vrid, "priority": PRIORITY[gw]})


def gwb_at(gw, vrid):
    return vrrp_set(
        {"group-id": vrid, "priority": PRIORITY_B[gw]},
        name="gwb",
        v6=False,
        ipv4=[VIP_B],
    )


BEFORE = {
    "gw": (2, "gw1", ("ipv4", "ipv6")),
    "gwb": (GROUP_B, "gw2", ("ipv4",)),
}
EXCHANGED = {
    "gw": (GROUP_B, "gw1", ("ipv4", "ipv6")),
    "gwb": (2, "gw2", ("ipv4",)),
}


def test_group_ids_exchanged():
    """gw at group-id 2 and gwb at 3 on one SVI exchange their group-ids
    in one commit on each gateway, the devices of each group are there:
    both sets elect a master at their new group-id on both gateways, gw
    with gw1 and gwb with gw2. Exchanged back, the same. Which of the
    commit and zebra's new bindings vrrpd hears first is not steered."""
    tgen = _tgen()
    for gw in GATEWAYS:
        add_macvlan(tgen.gears[gw], DEV_B6, SVI, MAC_B6, mode=VRRP_MODE)
    try:
        for gw in GATEWAYS:
            configure_sets(tgen, gw, [gw_at(gw, 2), gwb_at(gw, GROUP_B)])
        expect(check_groups, tgen, BEFORE, count=60)
        for want, (a, b) in ((EXCHANGED, (GROUP_B, 2)), (BEFORE, (2, GROUP_B))):
            for gw in GATEWAYS:
                configure_sets(tgen, gw, [gw_at(gw, a), gwb_at(gw, b)])
            expect(check_groups, tgen, want, count=60)
    finally:
        for gw in GATEWAYS:
            configure_sets(tgen, gw, [gw_at(gw, 2), gwb_at(gw, GROUP_B)])
            tgen.gears[gw].cmd("ip link del %s" % DEV_B6)
    expect(check_master, tgen, "gw1", extra=extra_b("gw2"), count=60)


def test_removed_set_gives_its_group():
    """In one commit on each gateway gwb goes and gw takes its group-id 3:
    gw elects a master at group-id 3 on both gateways. In one commit back,
    gw at 2 and gwb at 3 again: both elect."""
    tgen = _tgen()
    for gw in GATEWAYS:
        add_macvlan(tgen.gears[gw], DEV_B6, SVI, MAC_B6, mode=VRRP_MODE)
    try:
        for gw in GATEWAYS:
            configure_sets(tgen, gw, [gw_at(gw, 2), gwb_at(gw, GROUP_B)])
        expect(check_groups, tgen, BEFORE, count=60)
        for gw in GATEWAYS:
            configure_sets(tgen, gw, [gw_at(gw, GROUP_B)])
        expect(check_groups, tgen, {"gw": EXCHANGED["gw"]}, count=60)
        for gw in GATEWAYS:
            configure_sets(tgen, gw, [gw_at(gw, 2), gwb_at(gw, GROUP_B)])
        expect(check_groups, tgen, BEFORE, count=60)
    finally:
        for gw in GATEWAYS:
            configure_sets(tgen, gw, [gw_at(gw, 2), gwb_at(gw, GROUP_B)])
            tgen.gears[gw].cmd("ip link del %s" % DEV_B6)
    expect(check_master, tgen, "gw1", extra=extra_b("gw2"), count=60)


def check_vrrpd_without_svi(node):
    """vrrpd of node answers and has no virtual router on SVI, which is
    gone, and the set gw names why it does not serve."""
    out = node.vtysh_cmd("show vrrp json", isjson=False, daemon="vrrpd")
    try:
        routers = json.loads(out)
    except ValueError:
        return "%s: vrrpd does not answer: %r" % (node.name, out)
    left = [vr for vr in routers if vr.get("interface") == SVI]
    if left:
        return "%s: virtual routers on the deleted %s: %s" % (node.name, SVI, left)
    oper = vrrp_oper(node)
    for fam in ("ipv4", "ipv6"):
        if oper.get("%s-state" % fam) == "master":
            return "%s: gw %s-state master without %s: %s" % (node.name, fam, SVI, oper)
    return check_set_state(node, VNI, "not-bound", "anycast", "gw")


@pytest.mark.parametrize("gw, master", [("gw1", "gw2"), ("gw2", "gw1")])
def test_svi_deleted_under_set(gw, master):
    """The set gw alone on both gateways. The SVI under it, which no
    configuration names, is deleted on gw (the master gw1, then the
    backup gw2): vrrpd of gw keeps running, with no virtual router left on
    the SVI, the set names why it does not serve, and the other gateway
    serves. The SVI and its devices made again: gw1 is master again."""
    tgen = _tgen()
    node = tgen.gears[gw]
    for g in GATEWAYS:
        configure(tgen, g)
    expect(check_master, tgen, "gw1", count=60)
    node.vtysh_cmd("debug vrrp zebra", daemon="vrrpd")
    node.cmd_raises("ip link del %s" % SVI)
    try:
        expect(check_vrrpd_without_svi, node, count=30)
        holds(check_vrrpd_without_svi, node, seconds=3)
        expect(check_role, tgen.gears[master], "master", count=60)
    finally:
        vrrp_devices(node)
    expect(check_master, tgen, "gw1", count=90)
    assert not tgen.routers_have_failure(), tgen.errors


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
