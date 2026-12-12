#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The settings next to a redundancy-mode vrrp set, as hosts see them. vrrpd
on both gateways, gw1 at priority 150 (master), gw2 at 100 (backup), h1
behind gw1, h2 behind gw2, h3 behind leaf3, h4 behind leaf3 in the routed
bridge domain (VNI 200). A request a gateway routes reaches h4 with the
MAC of that gateway's SVI vlan200 as source.

Matrix:
- Two vrrp sets on one SVI (group-ids 2 and 3), gw1 master of the first,
  gw2 of the second: each gateway serves its own set's MAC, has zebra's
  drop filter for the other's (two handles at one preference) and routes
  only for the set it serves.
- What gw2's neighbor suppression answers h2 for the set's IPv6 address,
  in the four cells of evpn/arp-nd-community/send on the master (unset:
  the route carries the community with R 0, as irb/advertise-router-flag
  is off; none: no community) and default-router-flag on the backup
  (unset, which is host; router): R 1 only for send none with router.
  Expected to fail in all four cells (strict xfail): with neighbor
  suppression on, the backup's bridge answers nothing for an address of
  its own protodown device and does not pass the solicitation on.
- receive-immutable-flag honor and ignore on gw2 and leaf3: the binding
  of the set's IPv4 address follows each failover to the new master, on
  the backup and on leaf3.
- advertise/routes mac and none on the set and mac-ip advertise disable
  on the bridge domain: the master serves, the backup holds its filter,
  the backup takes the master's MAC-only route with mac, and h2 reaches
  h4 through gw1 only in each.
- A third node's route for the set's MAC while gw1 is master: leaf3
  learns the set's IPv4 MAC from h3 while the gateways advertise nothing.
  gw1 keeps serving and does not install leaf3's route. What gw1's
  receive-state counts for it is recorded in the log, not asserted.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from scapy.all import Ether, ICMPv6ND_NA, ICMPv6NDOptDstLLAddr, IPv6, rdpcap

from lib import topotest
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import get_topogen
from lib.topolog import logger

from vrrp_common import (
    GATEWAYS,
    HOSTS,
    NODE_LO,
    ROOT,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VNI,
    VRRP_MAC4,
    VRRP_MAC6,
    VRRP_MODE,
    access_port,
    add_macvlan,
    addr,
    check_delivery,
    check_master,
    check_remote_mac,
    check_role,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    ingress_filters,
    node_dataplane,
    set_leaf,
    start,
    unique_mac,
    vip,
    vip6,
    vrrp_set,
    vrrpd_router,
    zebra_filter,
    zebra_mac,
)
from irb_edge_common import echo_routers, ping, set_setting, set_state, zebra_neigh
from irb_receive_common import receive_state

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
H4 = ROUTED_HOST["h4"]["ip"]
H2_IP6 = "2001:db8:100::22"

# the second set: group-id 3, IPv4 only, on its own macvlan
GROUP_B = 3
MAC_B = "00:00:5e:00:01:%02x" % GROUP_B
DEV_B = "vr%db" % VNI
VIP_B = "10.0.%d.3" % VNI
PRIORITY_B = {"gw1": 100, "gw2": 150}

SEND = r"""
import socket, sys

dev, dst, src, count = sys.argv[1:5]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((dev, 0))
frame = b"".join(bytes.fromhex(x.replace(":", "")) for x in (dst, src, "88b5"))
for _ in range(int(count)):
    s.send(frame.ljust(60, b"\0"))
"""


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)
        access_port(node, "leaf3-eth2", ROUTED_VNI)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane, vrrpd=GATEWAYS, hosts=dict(HOSTS, **ROUTED_HOST))
    h2 = tgen.gears["h2"]
    h2.cmd_raises("sysctl -w net.ipv6.conf.h2-eth0.disable_ipv6=0")
    h2.cmd_raises("ip -6 addr add %s/64 dev h2-eth0 nodad" % H2_IP6)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def configure(tgen, gw, priority=None, **kw):
    edit_ok(
        tgen.gears[gw],
        "merge",
        ROOT,
        gateway_services(
            gw, sets=[vrrp_set({"priority": priority or PRIORITY[gw]}, **kw)]
        ),
    )


def check_routed_by(tgen, src, master, target=H4):
    """src's requests to target reach h4 routed by master only."""
    expect(ping, tgen.gears[src], target)
    got = echo_routers(tgen, src, target, "h4")
    other = [gw for gw in GATEWAYS if gw != master][0]
    assert not got.get(unique_mac(other, ROUTED_VNI)), "%s via %s: %s" % (
        src,
        other,
        got,
    )
    assert got.get(unique_mac(master, ROUTED_VNI)), "%s: %s routed none: %s" % (
        src,
        master,
        got,
    )


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "Both gateways take the set, gw1 is master of both families."
    tgen = _tgen()
    for gw in GATEWAYS:
        configure(tgen, gw)
    expect(check_master, tgen, "gw1", count=60)


#
# two sets on one SVI
#


def second_set(gw):
    return vrrp_set(
        {"group-id": GROUP_B, "priority": PRIORITY_B[gw]},
        name="gwb",
        v6=False,
        ipv4=[VIP_B],
    )


def check_two_sets(tgen):
    """gw1 serves the first set and holds the second's MAC off, gw2 the
    other way round: zebra's filters on each SVI name only the other's
    MACs."""
    want = {
        "gw1": ([VRRP_MAC4, VRRP_MAC6], [MAC_B]),
        "gw2": ([MAC_B], [VRRP_MAC4, VRRP_MAC6]),
    }
    for gw, (serves, holds) in want.items():
        node = tgen.gears[gw]
        role = (vrrpd_router(node, vrid=GROUP_B) or {}).get("v4", {}).get("status")
        if role != ("Master" if gw == "gw2" else "Backup"):
            return "%s: group %d ipv4 %s" % (gw, GROUP_B, role)
        for mac in serves:
            r = check_delivery(node, mac, True)
            if r:
                return r
        for mac in holds:
            r = check_delivery(node, mac, False)
            if r:
                return r
        got = [f for f in ingress_filters(node) if f[0] == zebra_filter(MAC_B)[0]]
        if got != sorted(zebra_filter(m) for m in holds):
            return "%s: zebra's filters %s, expected for %s" % (gw, got, holds)
    return None


def test_two_sets_on_one_svi():
    """A second vrrp set on vlan100, gw2 master of it: each gateway serves
    its set and drops only the other's MAC. h2 reaches h4 through gw1 by
    the first set's address, h1 through gw2 by the second set's."""
    tgen = _tgen()
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        dev = add_macvlan(node, DEV_B, SVI, MAC_B, mode=VRRP_MODE)
        addr(node, dev, VIP_B + "/32")
    h1 = tgen.gears["h1"]
    try:
        for gw in GATEWAYS:
            edit_ok(
                tgen.gears[gw],
                "merge",
                ROOT,
                gateway_services(
                    gw,
                    sets=[vrrp_set({"priority": PRIORITY[gw]}), second_set(gw)],
                ),
            )
        expect(check_two_sets, tgen, count=60)
        check_routed_by(tgen, "h2", "gw1")
        h1.cmd_raises("ip route add %s/32 via %s" % (H4, VIP_B))
        try:
            check_routed_by(tgen, "h1", "gw2")
        finally:
            h1.cmd_raises("ip route del %s/32 via %s" % (H4, VIP_B))
    finally:
        for gw in GATEWAYS:
            edit_ok(
                tgen.gears[gw],
                "remove",
                "/frr-services:services/l3vpn[name='T10']/vpls[name='bd%d']"
                "/irb/anycast[name='gwb']" % VNI,
            )
            tgen.gears[gw].cmd("ip link del %s" % DEV_B)
    expect(check_master, tgen, "gw1", count=60)


#
# what the backup's neighbor suppression answers for the IPv6 gateway
#

NA_CAPTURES = [0]


def answers(tgen, ip):
    """h2 forgets ip and pings it, so its kernel solicits ip: the Neighbor
    Advertisements for ip h2 received, as (source MAC, R, target lladdr)."""
    h2 = tgen.gears["h2"]
    NA_CAPTURES[0] += 1
    path = os.path.join(tgen.logdir, "na-%d.pcap" % NA_CAPTURES[0])
    proc = start_capture(h2, "h2-eth0", path, "icmp6")
    h2.run("ip -6 neigh del %s dev h2-eth0" % ip)
    h2.run("ping -6 -c 1 -W 1 %s" % ip)
    stop_capture(h2, proc, path)
    out = []
    for pkt in rdpcap(path):
        if ICMPv6ND_NA not in pkt or pkt[ICMPv6ND_NA].tgt != ip:
            continue
        opt = pkt[ICMPv6NDOptDstLLAddr].lladdr if ICMPv6NDOptDstLLAddr in pkt else None
        out.append((pkt[Ether].src, pkt[ICMPv6ND_NA].R, opt, pkt[IPv6].dst))
    return out


def check_answer(tgen, router):
    got = answers(tgen, vip6(VNI))
    want = [(VRRP_MAC6, int(router), VRRP_MAC6, H2_IP6)]
    if got != want:
        return "h2 solicited %s: %s, expected %s" % (vip6(VNI), got, want)
    return None


# The set's IPv6 address stays on the backup's protodown device, an upper
# device of the SVI: the bridge takes it for its own, answers no
# solicitation for it and sends none to a port with neighbor suppression.
SUPPRESSED = pytest.mark.xfail(
    reason="the backup's bridge suppresses solicitations for the set's addresses",
    strict=True,
)


@pytest.mark.parametrize(
    "send,default,router",
    [
        pytest.param(None, None, False, marks=SUPPRESSED),
        pytest.param(None, "router", False, marks=SUPPRESSED),
        pytest.param("none", None, False, marks=SUPPRESSED),
        pytest.param("none", "router", True, marks=SUPPRESSED),
    ],
)
def test_backup_answers_for_ipv6_gateway(send, default, router):
    """evpn/arp-nd-community/send at send on the master gw1's bridge domain,
    default-router-flag at default on the backup gw2, neigh_suppress on
    gw2's VXLAN port: gw2's bridge answers h2's solicitation of the set's
    IPv6 address from the master's route, once, with the set's MAC and R
    as router."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    gw2.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")
    try:
        set_setting(gw1, "arp-nd-community/send", send, "bridge-domain", VNI)
        set_setting(gw2, "arp-nd-community/default-router-flag", default, "global")
        expect(check_master, tgen, "gw1")
        expect(check_answer, tgen, router, count=5)
    finally:
        gw2.cmd_raises("bridge link set dev vxlan0 neigh_suppress off")
        set_setting(gw1, "arp-nd-community/send", None, "bridge-domain", VNI)
        set_setting(gw2, "arp-nd-community/default-router-flag", None, "global")


#
# receive-immutable-flag across a failover
#


def check_binding(tgen, master):
    """The set's IPv4 address is a remote neighbor on the set's MAC toward
    master, on the other gateway and on leaf3."""
    for name in [gw for gw in GATEWAYS if gw != master] + ["leaf3"]:
        n = zebra_neigh(tgen.gears[name], VNI, vip(VNI))
        if (
            not n
            or n.get("type") != "remote"
            or n.get("mac") != VRRP_MAC4
            or n.get("remoteVtep") != NODE_LO[master]
        ):
            return "%s: %s is %s, expected remote %s toward %s" % (
                name,
                vip(VNI),
                n,
                VRRP_MAC4,
                master,
            )
    return None


@pytest.mark.parametrize("immutable", ["honor", "ignore"])
def test_immutable_binding_follows_failover(immutable):
    """receive-immutable-flag at immutable on gw2 and leaf3 (and gw1, which
    becomes the backup): the master's routes carry I. gw1 below gw2's
    priority: the binding moves to gw2 on gw1 and leaf3; back: to gw1."""
    tgen = _tgen()
    path = "arp-nd-community/receive-immutable-flag"
    for name in ("gw1", "gw2", "leaf3"):
        set_setting(tgen.gears[name], path, immutable, "global")
    try:
        expect(check_binding, tgen, "gw1")
        configure(tgen, "gw1", 50)
        try:
            expect(check_master, tgen, "gw2", count=60)
            expect(check_binding, tgen, "gw2")
        finally:
            configure(tgen, "gw1")
        expect(check_master, tgen, "gw1", count=60)
        expect(check_binding, tgen, "gw1")
    finally:
        for name in ("gw1", "gw2", "leaf3"):
            set_setting(tgen.gears[name], path, None, "global")


#
# what the set advertises
#

MAC_IP = "domain[name=dc]/evpn/mac-ip/advertise"


def check_advertise(tgen, mode):
    """gw1 serves, gw2 holds its filter. With routes mac gw2 has the
    master's MAC-only route as a remote MAC toward gw1, with none and with
    mac-ip advertise disable it has no remote MAC for the set's MAC, and
    the master's set reads disabled."""
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    for fam in ("ipv4", "ipv6"):
        for node, role in ((gw1, "master"), (gw2, "backup")):
            r = check_role(node, role, (fam,))
            if r:
                return r
    for mac in (VRRP_MAC4, VRRP_MAC6):
        r = check_delivery(gw1, mac, True) or check_delivery(gw2, mac, False)
        if r:
            return r
        if mode == "mac":
            r = check_remote_mac(gw2, mac, "gw1")
            if r:
                return r
        else:
            m = zebra_mac(gw2, VNI, mac)
            if m and m.get("type") == "remote":
                return "gw2: %s is %s, expected no remote MAC" % (mac, m)
            state = set_state(gw1, VNI, "anycast", "gw")[0]
            if state != "disabled":
                return "gw1: advertise-state %s, expected disabled" % state
    return None


@pytest.mark.parametrize("mode", ["mac", "none", "mac-ip-disable"])
def test_advertise_modes(mode):
    """advertise/routes mac and none on the set on both gateways, and
    mac-ip advertise disable on the bridge domain: the delivery serves on
    the master and holds on the backup in each, h2 reaches h4 through gw1
    only. Back to the defaults, gw1 is master as before."""
    tgen = _tgen()
    try:
        for gw in GATEWAYS:
            if mode == "mac-ip-disable":
                set_leaf(tgen.gears[gw], VNI, MAC_IP, "disable")
            else:
                configure(tgen, gw, advertise={"routes": mode})
        expect(check_advertise, tgen, mode, count=60)
        check_routed_by(tgen, "h2", "gw1")
    finally:
        for gw in GATEWAYS:
            if mode == "mac-ip-disable":
                set_leaf(tgen.gears[gw], VNI, MAC_IP, "enable")
            else:
                configure(tgen, gw, advertise={"routes": "mac-ip"})
    expect(check_master, tgen, "gw1", count=60)


#
# a third node's route for the set's MAC
#


def test_third_node_route_while_master():
    """leaf3 learns the set's IPv4 MAC from frames h3 sends while the
    gateways advertise nothing for the set: leaf3 advertises it. gw1, the
    master, keeps serving and keeps the MAC local, not as leaf3's. gw1's
    receive-state for it is recorded."""
    tgen = _tgen()
    gw1, leaf3, h3 = tgen.gears["gw1"], tgen.gears["leaf3"], tgen.gears["h3"]
    before = receive_state(gw1, VNI)
    try:
        for gw in GATEWAYS:
            configure(tgen, gw, advertise={"routes": "none"})
        expect(check_advertise, tgen, "none", count=60)
        rc, _, err = h3.net.cmd_status(
            [
                sys.executable,
                "-I",
                "-S",
                "-c",
                SEND,
                "h3-eth0",
                "ff:ff:ff:ff:ff:ff",
                VRRP_MAC4,
                "5",
            ]
        )
        assert rc == 0, err

        def leaf3_local():
            m = zebra_mac(leaf3, VNI, VRRP_MAC4)
            if not m or m.get("type") != "local":
                return "leaf3: %s is %s, expected local" % (VRRP_MAC4, m)
            return None

        expect(leaf3_local)

        def gw1_keeps():
            m = zebra_mac(gw1, VNI, VRRP_MAC4)
            if m and m.get("type") == "remote":
                return "gw1: %s is %s, installed from leaf3" % (VRRP_MAC4, m)
            out = gw1.vtysh_cmd(
                "show bgp l2vpn evpn route vni %d mac %s json" % (VNI, VRRP_MAC4)
            )
            if NODE_LO["leaf3"] not in out:
                return "gw1: no route of leaf3 for %s yet: %s" % (VRRP_MAC4, out)
            return check_delivery(gw1, VRRP_MAC4, True)

        expect(gw1_keeps)
        after = receive_state(gw1, VNI)
        logger.info(
            "gw1 receive-state before leaf3's route %s, with it %s",
            json.dumps(before, sort_keys=True),
            json.dumps(after, sort_keys=True),
        )
    finally:
        leaf3.cmd("bridge fdb del %s dev leaf3-eth1 vlan %d master" % (VRRP_MAC4, VNI))
        for gw in GATEWAYS:
            configure(tgen, gw, advertise={"routes": "mac-ip"})
    expect(check_master, tgen, "gw1", count=60)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
