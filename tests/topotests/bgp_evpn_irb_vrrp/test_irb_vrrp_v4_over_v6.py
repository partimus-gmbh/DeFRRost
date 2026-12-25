#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A vrrp set with vrrp/ipv4/advertisement-family ipv6: its IPv6 instance
elects for the IPv4 addresses too, there is no IPv4 instance, and the SVI
needs no IPv4 address. gw1 at priority 150, gw2 at 100.

The devices and the MACs do not change with the knob: the IPv4 addresses
stay on the macvlan vr100 with 00:00:5e:00:01:02, so hosts see that MAC
for them under every value, and gratuitous ARP leaves from it. The IPv6
instance sends from the SVI's link-local through vr100v6
(00:00:5e:00:02:02, RFC 9568 section 7.2: the source MAC of an IPv6
advertisement). Zebra holds both devices protodown on the backup, by the
state of the one IPv6 instance, and keeps the set's addresses on both
only on the master.

Without IPv6 addresses the advertisements carry an address count of 0,
against RFC 9568 section 5.2.5 (minimum 1, a receiver ignores 0), as
keepalived with native_ipv6 and no_virtual_ipaddress sends them: vrrpd
takes a count of 0 only on an instance that has no address itself.
vr100v6 is then only the carrier of the advertisements: it sends no router
advertisement and no IPv6 type-2 route is advertised for it.

The matrix of ipv4/advertisement-family: unset, ipv4 and ipv6 on an IPv4
only set, ipv6 on a dual stack set, the two gateways at different values,
a change on a running set (also while each gateway is master of one
family, preempt false), either device set administratively down on the
master, and ipv6 against advertise/routes (mac-ip, mac,
none), against a router-advertisement container (none, another set as the
source, the set as the source), against preempt (true, false) and next to
an all-active and an external-vrrp set.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import get_topogen
from scapy.all import rdpcap
from scapy.layers.inet6 import ICMPv6ND_NA
from scapy.layers.l2 import ARP, Ether

from vrrp_common import (
    GATEWAYS,
    GROUP_ID,
    HOSTS,
    ROOT,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VLL,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MAC4,
    VRRP_MAC6,
    VRRP_MODE,
    access_port,
    add_macvlan,
    addr,
    sample_roles,
    two_masters,
    zebra_status,
    anycast_oper,
    bridge_local,
    capture_adverts,
    check_delivery,
    check_addresses,
    check_admin_down,
    check_protodown,
    device_addrs,
    check_remote_mac,
    check_set_state,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    holds,
    set_leaf,
    ingress_filters,
    irb_routed,
    link_local,
    local_fdb,
    node_dataplane,
    senders,
    start,
    type2,
    unique_ip,
    unique_ip6,
    unique_mac,
    vip,
    vip6,
    vrrp_oper,
    vrrp_set,
    vrrpd_instance,
)
from irb_edge_common import (
    echo_routers,
    eui64_ll,
    keep_bgp,
    kernel_neigh,
    ping,
    services,
    vpls,
)
from irb_ra_common import Capture, check_ra_oper, check_ra_sent, ra_sent
from irb_receive_common import receive_state

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
USERS = ("h1", "h2", "h3")
H4 = ROUTED_HOST["h4"]["ip"]
FAST = {"max-interval": 4, "min-interval": 3}
# the kernel's EUI-64 link-local of vr100v6, which addrgenmode none leaves out
DEV6_LL = eui64_ll(VRRP_MAC6)

# the all-active IPv6 set ra, a source of router advertisements
RA_ID = 32
RA_MAC = "00:00:5e:00:02:%02x" % RA_ID
RA_DEV = "ra%d" % VNI
RA_LL = "fe80::20"

# an all-active and an external-vrrp set beside the vrrp set
AA_ID = 10
AA_MAC = "00:00:5e:00:01:%02x" % AA_ID
AA_DEV = "aa%d" % VNI
AA_IP = "10.0.%d.2" % VNI
EX_ID = 20
EX_MAC = "00:00:5e:00:01:%02x" % EX_ID
EX_DEV = "ex%d" % VNI
EX_IP = "10.0.%d.4" % VNI
EX_HOLDER = "gw2"
AA_SET = {"name": "aa", "auto-mac-id": AA_ID, "ipv4": [AA_IP]}
EX_SET = {
    "name": "ex",
    "redundancy-mode": "external-vrrp",
    "auto-mac-id": EX_ID,
    "ipv4": [EX_IP],
}
RA_SET = {"name": "ra", "auto-mac-id": RA_ID, "ipv6": {"link-local": RA_LL}}

ADMIN_PATH = "irb/anycast[name=gw]/vrrp/admin-state"


def dataplane(node):
    if node.name not in GATEWAYS:
        node_dataplane(node)
        if node.name == "leaf3":
            access_port(node, "leaf3-eth2", ROUTED_VNI)
        return
    gateway_dataplane(node)
    ra = add_macvlan(node, RA_DEV, SVI, RA_MAC, mode=VRRP_MODE)
    addr(node, ra, RA_LL + "/64")
    local_fdb(node, RA_MAC, VNI)
    aa = add_macvlan(node, AA_DEV, SVI, AA_MAC, mode=VRRP_MODE)
    addr(node, aa, AA_IP + "/32")
    local_fdb(node, AA_MAC, VNI)
    ex = add_macvlan(node, EX_DEV, SVI, EX_MAC, mode=VRRP_MODE)
    if node.name == EX_HOLDER:
        addr(node, ex, EX_IP + "/32")


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane, vrrpd=GATEWAYS, hosts=dict(HOSTS, **ROUTED_HOST))
    for h in USERS:
        dev = "%s-eth0" % h
        for knob in ("disable_ipv6=0", "accept_ra=2"):
            tgen.gears[h].cmd_raises("sysctl -w net.ipv6.conf.%s.%s" % (dev, knob))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# configuration
#


def gw_set(gw, af=None, v6=True, priority=None, vrrp=None, **kw):
    """The vrrp set gw: ipv4/advertisement-family af (None: unset), IPv6
    addresses when v6, at priority (gw's own unless given)."""
    opts = {"priority": priority or PRIORITY[gw]}
    if af:
        opts["ipv4"] = {"advertisement-family": af}
    opts.update(vrrp or {})
    return vrrp_set(opts, v6=v6, **kw)


def configure(tgen, gw, svi4=True, others=(), ra=None, ra_source=None, **kw):
    """The whole frr-services configuration of gw in one commit: the set
    gw (gw_set() with kw), then the sets others, router advertisements ra
    (None: no container) from ra_source. svi4: the unique set has the
    SVI's IPv4 address."""
    node = tgen.gears[gw]
    unique = {"ipv6": {"address": [unique_ip6(gw, VNI) + "/64"]}}
    if svi4:
        unique["ipv4"] = {"address": [unique_ip(gw, VNI) + "/24"]}
    irb = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": unique,
        "anycast": [gw_set(gw, **kw)] + list(others),
    }
    if ra is not None:
        irb["router-advertisement"] = dict(ra, source={"anycast": ra_source})
        irb["advertise-router-flag"] = "enable"
    edit_ok(
        node,
        "replace",
        ROOT,
        keep_bgp(node, services(vpls(VNI, irb), vpls(ROUTED_VNI, irb_routed(gw)))),
    )


def configure_all(tgen, **kw):
    for gw in GATEWAYS:
        configure(tgen, gw, **kw)


# what the gateways' devices hold now, see layout()
LAYOUT = {"v6": True, "svi4": True}


def layout(tgen, v6=True, svi4=True):
    """The devices of both gateways: the set's IPv6 addresses on vr100v6
    (v6), the SVI's IPv4 address (svi4)."""
    if LAYOUT["v6"] != v6:
        v6_devices(tgen, v6)
        LAYOUT["v6"] = v6
    if LAYOUT["svi4"] != svi4:
        svi_ipv4(tgen, svi4)
        LAYOUT["svi4"] = svi4


def v6_devices(tgen, add):
    """The set's IPv6 addresses on vr100v6 of both gateways (add) or none
    there but the device's EUI-64 link-local, as the kernel gives it. An
    address zebra took off a backup's device is not there to delete."""
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        have = device_addrs(node, VRRP_DEV6)
        for a, plen in ((VLL, 64), (vip6(VNI), 128)):
            if add:
                addr(node, VRRP_DEV6, "%s/%d" % (a, plen))
            elif a in have:
                addr(node, VRRP_DEV6, "%s/%d" % (a, have[a]), False)
        addr(node, VRRP_DEV6, DEV6_LL + "/64", not add)


def svi_ipv4(tgen, add):
    """The SVI's IPv4 address on both gateways (add), or none: then the
    set's IPv4 address is on vr100 with the subnet's prefix, as on a link
    without per-node IPv4 addresses."""
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        # only where the address is: zebra keeps it off a backup's device.
        # The new length first, so the device never lacks the address: zebra
        # would put it back on a master in between.
        plen = device_addrs(node, VRRP_DEV4).get(vip(VNI))
        want = 32 if add else 24
        if plen and plen != want:
            addr(node, VRRP_DEV4, "%s/%d" % (vip(VNI), want))
            addr(node, VRRP_DEV4, "%s/%d" % (vip(VNI), plen), False)
        addr(node, SVI, unique_ip(gw, VNI) + "/24", add)


#
# checks
#


def anycast_macs(dut, gw):
    "The VRRP and auto MACs of gw's type-2 routes in VNI 100, as dut has them."
    return {k[0] for k in (type2(dut, gw, VNI) or {}) if k[0].startswith("00:00:5e:")}


def check_macs(tgen, gw, want):
    """gw advertises exactly the anycast MACs want in VNI 100, at the spine
    and at leaf3, and no route of the address-less device's link-local."""
    node = tgen.gears[gw]
    for dut in ("spine", "leaf3"):
        got = anycast_macs(tgen.gears[dut], node)
        if got != set(want):
            return "%s at %s: anycast MACs %s, expected %s" % (
                gw,
                dut,
                sorted(got),
                sorted(want),
            )
        lls = [k for k in (type2(tgen.gears[dut], node, VNI) or {}) if k[1] == DEV6_LL]
        if lls:
            return "%s at %s: routes of %s: %s" % (gw, dut, DEV6_LL, lls)
    return None


def check_over6(tgen, master, dual=True, routes="mac-ip", extra=None, other="backup"):
    """master serves the set by its IPv6 instance, the other gateway stands
    by: in zebra both families (ipv4 only without dual) read the IPv6
    instance's role and ipv4-version is absent, vrrpd's IPv4 instance
    never started; on the backup both macvlans are protodown and zebra's
    filters of the set's MACs (only 0x5e0001VV without dual) are on the
    SVI, on the master neither. The advertised anycast MACs follow routes
    (mac-ip, mac, none), extra ({gw: [MAC, ...]}) names those of other sets.
    other: the role of the other gateway, initialize when its instance
    does not run (vrrpd is then not asked)."""
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        role = "master" if gw == master else other
        oper = vrrp_oper(node)
        want = {
            "ipv4-state": role,
            "ipv6-state": role if dual else None,
            "ipv4-version": None,
        }
        got = {k: oper.get(k) for k in want}
        if got != want:
            return "%s: %s, expected %s (%s)" % (gw, got, want, oper)
        v6 = v4 = None
        if role != "initialize":
            v6 = vrrpd_instance(node, "ipv6").get("status")
            v4 = vrrpd_instance(node, "ipv4").get("status")
        if role != "initialize" and (
            v6 != role.capitalize() or v4 not in (None, "Initialize")
        ):
            return "%s: vrrpd v6 %s, v4 %s, expected %s and no IPv4 instance" % (
                gw,
                v6,
                v4,
                role,
            )
        for dev in (VRRP_DEV4, VRRP_DEV6):
            r = check_protodown(node, dev, gw != master)
            if r:
                return r
        # the set's addresses are on both devices of the master only
        r = check_addresses(node, "ipv4", gw == master, dev=VRRP_DEV4)
        if not r and dual:
            r = check_addresses(node, "ipv6", gw == master, dev=VRRP_DEV6)
        if r:
            return r
        macs = (VRRP_MAC4, VRRP_MAC6) if dual else (VRRP_MAC4,)
        for mac in macs:
            r = check_delivery(node, mac, gw == master)
            if r:
                return r
            if gw != master and routes != "none":
                r = check_remote_mac(node, mac, master)
                if r:
                    return r
        if not dual:
            f6 = [f for f in ingress_filters(node) if f[3] == VRRP_MAC6]
            l6 = bridge_local(node, VRRP_MAC6, VNI)
            if f6 or l6:
                return "%s: filters %s, entries %s of %s, expected none" % (
                    gw,
                    f6,
                    l6,
                    VRRP_MAC6,
                )
        want_macs = list((extra or {}).get(gw, ()))
        if gw == master and routes != "none":
            want_macs += macs
        r = check_macs(tgen, gw, want_macs)
        if r:
            return r
    if routes == "mac-ip":
        present = [(VRRP_MAC4, vip(VNI))]
        if dual:
            present.append((VRRP_MAC6, vip6(VNI)))
        return check_type2(
            tgen.gears["spine"], tgen.gears[master], VNI, present=present, static=True
        )
    return None


def check_host_mac(tgen, hosts=("h1", "h3")):
    """Each host of hosts resolves the set's IPv4 address to
    00:00:5e:00:01:VRID and reaches it."""
    for h in hosts:
        host = tgen.gears[h]
        r = ping(host, vip(VNI))
        if r:
            return "%s -> %s: %s" % (h, vip(VNI), r)
        n = kernel_neigh(host, "%s-eth0" % h, vip(VNI))
        if not n or n.get("lladdr") != VRRP_MAC4:
            return "%s: %s is %s, expected %s" % (h, vip(VNI), n, VRRP_MAC4)
    return None


def forget_vip(tgen, hosts=("h1", "h3")):
    for h in hosts:
        tgen.gears[h].cmd("ip neigh flush dev %s-eth0" % h)


def check_routed_by(tgen, src, master):
    """src's requests to h4 through the set's IPv4 address reach h4 routed
    by master only."""
    expect(ping, tgen.gears[src], H4)
    got = echo_routers(tgen, src, H4, "h4")
    other = [gw for gw in GATEWAYS if gw != master][0]
    assert not got.get(unique_mac(other, ROUTED_VNI)), "%s: %s routed %s" % (
        src,
        other,
        got,
    )
    assert got.get(unique_mac(master, ROUTED_VNI)), "%s: %s routed none: %s" % (
        src,
        master,
        got,
    )


class NeighCapture:
    "ARP and neighbor advertisements seen on an interface, until stop()."

    count = 0

    def __init__(self, node, iface):
        NeighCapture.count += 1
        self.node = node
        self.path = os.path.join(
            get_topogen().logdir, "neigh-%s-%d.pcap" % (node.name, NeighCapture.count)
        )
        self.proc = start_capture(node, iface, self.path, "arp or icmp6")

    def stop(self):
        """(ARP, NA): [(Ethernet source, sender MAC, sender address)] of the
        ARP packets, [(Ethernet source, target)] of the neighbor
        advertisements."""
        stop_capture(self.node, self.proc, self.path)
        arps, nas = [], []
        for p in rdpcap(self.path):
            if ARP in p:
                arps.append((p[Ether].src, p[ARP].hwsrc, p[ARP].psrc))
            elif ICMPv6ND_NA in p:
                nas.append((p[Ether].src, p[ICMPv6ND_NA].tgt))
        return arps, nas


def move_master(tgen, to, cfg, **checks):
    """Make to the master by priority (gw1 below gw2's, or back at its
    own), with the configuration cfg (configure()'s keywords), and wait
    for check_over6(tgen, to, **checks)."""
    if to == "gw2":
        configure(tgen, "gw1", priority=50, **cfg)
    else:
        configure(tgen, "gw1", **cfg)
    expect(check_over6, tgen, to, count=60, **checks)


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


#
# an IPv4 only set at each value
#


def check_ipv4_instance(tgen, master):
    """The IPv4 instance elects: master is IPv4 master, the other gateway
    backup, ipv4-version 3, no ipv6-state."""
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        role = "master" if gw == master else "backup"
        oper = vrrp_oper(node)
        want = {"ipv4-state": role, "ipv6-state": None, "ipv4-version": 3}
        got = {k: oper.get(k) for k in want}
        if got != want:
            return "%s: %s, expected %s" % (gw, got, want)
        if vrrpd_instance(node, "ipv4").get("status") != role.capitalize():
            return "%s: vrrpd v4 %s" % (gw, vrrpd_instance(node, "ipv4"))
        r = check_protodown(node, VRRP_DEV4, gw != master)
        if r:
            return r
        r = check_delivery(node, VRRP_MAC4, gw == master)
        if r:
            return r
        r = check_macs(tgen, gw, [VRRP_MAC4] if gw == master else [])
        if r:
            return r
    return None


@pytest.mark.parametrize("af", [None, "ipv4", "ipv6"])
def test_ipv4_only_set(af):
    """An IPv4 only set, vr100v6 without addresses but its kernel
    link-local. Unset and ipv4: an IPv4 instance elects, IPv4 VRRP from the
    SVI's address on the wire, no IPv6 VRRP. ipv6, the SVIs without IPv4
    addresses: an IPv6 instance with an address count of 0 from the SVI's
    link-local and the MAC of vr100v6, no IPv4 VRRP on the wire; on the
    backup both macvlans protodown, only the filter 0x5e0001VV on the SVI.
    With each value h1 and h3 resolve the set's address to
    00:00:5e:00:01:VRID, the spine has gw1's route of it with that MAC,
    and oper-mac-ipv4 reads it."""
    tgen = _tgen()
    layout(tgen, v6=False, svi4=af != "ipv6")
    configure_all(tgen, af=af, v6=False, svi4=af != "ipv6")
    forget_vip(tgen)
    if af == "ipv6":
        expect(check_over6, tgen, "gw1", dual=False, count=60)
        adverts = capture_adverts(tgen, families=("ipv6",))
        assert not senders(adverts, "ipv4"), adverts
        assert set(senders(adverts, "ipv6")) == {
            link_local(tgen.gears["gw1"])[0]
        }, adverts
        for a in adverts:
            assert a["vrid"] == GROUP_ID and a["mac"] == VRRP_MAC6, a
            assert a["addrs"] == [], a
    else:
        expect(check_ipv4_instance, tgen, "gw1", count=60)
        adverts = capture_adverts(tgen, families=("ipv4",))
        assert not senders(adverts, "ipv6"), adverts
        assert set(senders(adverts, "ipv4")) == {unique_ip("gw1", VNI)}, adverts
        for a in adverts:
            assert a["mac"] == VRRP_MAC4 and a["addrs"] == [vip(VNI)], a
    expect(check_host_mac, tgen)
    r = check_type2(
        tgen.gears["spine"], tgen.gears["gw1"], VNI, present=[(VRRP_MAC4, vip(VNI))]
    )
    assert r is None, r
    for gw in GATEWAYS:
        o = anycast_oper(tgen.gears[gw], VNI)
        assert o.get("oper-mac-ipv4") == VRRP_MAC4, o


#
# the address-less 02 device of an IPv4 only set with ipv6
#


def interface_ra_sent(node, dev):
    "What zebra's interface sender of dev has sent."
    out = node.vtysh_cmd("show interface %s json" % dev, isjson=True)
    return out.get(dev, {}).get("ndRouterAdvertisementsSent", 0)


def from_dev6(ras):
    "The router advertisements of ras with vr100v6's MAC or link-local as source."
    return [r for r in ras if r["smac"] == VRRP_MAC6 or r["src"] == DEV6_LL]


@pytest.mark.parametrize("ra", ["none", "other-set"])
def test_address_less_device_sends_no_router_advertisement(ra):
    """vr100v6 of an IPv4 only set with ipv6, through a failover each way:
    no router advertisement leaves it, by a capture on it on both gateways
    and on h1. none: no router-advertisement container, zebra's interface
    sender of vr100v6 sent nothing. other-set: the all-active IPv6 set ra is
    the source, h1 receives its advertisements and none from vr100v6."""
    tgen = _tgen()
    layout(tgen, v6=False, svi4=False)
    kw = {"af": "ipv6", "v6": False, "svi4": False}
    checks = {"dual": False}
    if ra == "other-set":
        kw.update(others=(RA_SET,), ra=FAST, ra_source="ra")
        checks["extra"] = {gw: [RA_MAC] for gw in GATEWAYS}
    configure_all(tgen, **kw)
    expect(check_over6, tgen, "gw1", count=60, **checks)
    caps = {gw: Capture(tgen.gears[gw], VRRP_DEV6) for gw in GATEWAYS}
    caps["h1"] = Capture(tgen.gears["h1"], "h1-eth0")
    try:
        for to in ("gw2", "gw1"):
            move_master(tgen, to, kw, **checks)
            if ra == "other-set":
                for gw in GATEWAYS:
                    node = tgen.gears[gw]
                    expect(check_ra_sent, node, VNI, ra_sent(node, VNI) + 2, count=60)
            else:
                capture_adverts(tgen, families=("ipv6",), count=4)
    finally:
        got = {name: c.stop()[0] for name, c in caps.items()}
    for name, ras in got.items():
        assert not from_dev6(ras), "%s: from %s: %s" % (name, VRRP_DEV6, ras)
    if ra == "other-set":
        assert [r for r in got["h1"] if r["smac"] == RA_MAC], got["h1"]
    else:
        assert not got["h1"], got["h1"]
        for gw in GATEWAYS:
            assert interface_ra_sent(tgen.gears[gw], VRRP_DEV6) == 0, gw


@pytest.mark.parametrize("routes", ["mac-ip", "mac", "none"])
def test_address_less_device_no_ipv6_route(routes):
    """An IPv4 only set with ipv6 under advertise/routes routes, through a
    failover each way: at the spine and at leaf3 no route of
    00:00:5e:00:02:VRID (no MAC/IP route with an IPv6 address, the
    device's link-local included, no bare MAC route), the master's IPv4
    part as usual (mac-ip: its MAC/IP route, static; mac: its bare MAC
    route; none: nothing), none from the backup."""
    tgen = _tgen()
    layout(tgen, v6=False, svi4=False)
    kw = {"af": "ipv6", "v6": False, "svi4": False, "advertise": {"routes": routes}}
    configure_all(tgen, **kw)
    expect(check_over6, tgen, "gw1", dual=False, routes=routes, count=60)
    for to in ("gw2", "gw1"):
        move_master(tgen, to, kw, dual=False, routes=routes)


def test_ipv6_address_makes_the_ipv6_part():
    """The set's IPv6 address and link-local added to the set and to
    vr100v6: the device is the IPv6 part, the master advertises
    00:00:5e:00:02:VRID with them. Removed again, the routes go."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=False)
    configure_all(tgen, af="ipv6", svi4=False)
    expect(check_over6, tgen, "gw1", count=60)
    # the addresses leave the set first: zebra puts back no address the set
    # no longer has
    configure_all(tgen, af="ipv6", v6=False, svi4=False)
    layout(tgen, v6=False, svi4=False)
    expect(check_over6, tgen, "gw1", dual=False, count=60)


def test_gateways_at_different_values():
    """gw1 at ipv4, gw2 at ipv6 on an IPv4 only set: gw1 runs an IPv4
    instance, gw2 an IPv6 instance, they share none, so both are master of
    the IPv4 addresses and both advertise 00:00:5e:00:01:VRID. Both at
    ipv6 again: one master."""
    tgen = _tgen()
    layout(tgen, v6=False, svi4=True)
    configure(tgen, "gw1", af="ipv4", v6=False)
    configure(tgen, "gw2", af="ipv6", v6=False)

    def check():
        for gw in GATEWAYS:
            oper = vrrp_oper(tgen.gears[gw])
            if oper.get("ipv4-state") != "master":
                return "%s: %s, expected master" % (gw, oper)
            r = check_macs(tgen, gw, [VRRP_MAC4])
            if r:
                return r
        if vrrpd_instance(tgen.gears["gw1"], "ipv4").get("status") != "Master":
            return "gw1: %s" % vrrpd_instance(tgen.gears["gw1"], "ipv4")
        if vrrpd_instance(tgen.gears["gw2"], "ipv6").get("status") != "Master":
            return "gw2: %s" % vrrpd_instance(tgen.gears["gw2"], "ipv6")
        return None

    expect(check, count=60)
    configure(tgen, "gw1", af="ipv6", v6=False)
    expect(check_over6, tgen, "gw1", dual=False, count=60)


#
# a dual stack set with ipv6
#


def test_dual_stack():
    """A dual stack set with ipv6: one IPv6 instance elects for both
    families, its advertisements list the set's link-local and IPv6
    address, no IPv4 VRRP on the wire. On becoming master gw1 sends
    gratuitous ARP for the IPv4 address from vr100 (00:00:5e:00:01:VRID as
    Ethernet source and sender) and unsolicited neighbor advertisements
    for the IPv6 address from vr100v6, none of the IPv4 address from
    vr100v6."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=True)
    configure_all(tgen, af="ipv6")
    expect(check_over6, tgen, "gw1", count=60)
    adverts = capture_adverts(tgen, families=("ipv6",))
    assert not senders(adverts, "ipv4"), adverts
    assert set(senders(adverts, "ipv6")) == {link_local(tgen.gears["gw1"])[0]}, adverts
    for a in adverts:
        assert a["mac"] == VRRP_MAC6 and a["addrs"] == [VLL, vip6(VNI)], a
    move_master(tgen, "gw2", {"af": "ipv6"})
    cap = NeighCapture(tgen.gears["h1"], "h1-eth0")
    try:
        move_master(tgen, "gw1", {"af": "ipv6"})
    finally:
        arps, nas = cap.stop()
    assert (VRRP_MAC4, VRRP_MAC4, vip(VNI)) in arps, arps
    assert not [a for a in arps if VRRP_MAC6 in a[:2]], arps
    assert (VRRP_MAC6, vip6(VNI)) in nas, nas


def check_classic(tgen, master):
    """The set at ipv4: both instances elect, master is master of both,
    ipv4-version 3."""
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        role = "master" if gw == master else "backup"
        oper = vrrp_oper(node)
        want = {"ipv4-state": role, "ipv6-state": role, "ipv4-version": 3}
        got = {k: oper.get(k) for k in want}
        if got != want:
            return "%s: %s, expected %s" % (gw, got, want)
        for fam in ("ipv4", "ipv6"):
            if vrrpd_instance(node, fam).get("status") != role.capitalize():
                return "%s: vrrpd %s %s" % (gw, fam, vrrpd_instance(node, fam))
        for dev in (VRRP_DEV4, VRRP_DEV6):
            r = check_protodown(node, dev, gw != master)
            if r:
                return r
    return None


def check_entries_kept(tgen, hosts=("h1", "h3")):
    "The hosts' entries of the set's IPv4 address still name 00:00:5e:00:01:VRID."
    for h in hosts:
        n = kernel_neigh(tgen.gears[h], "%s-eth0" % h, vip(VNI))
        if not n or n.get("lladdr") != VRRP_MAC4:
            return "%s: %s is %s, expected %s" % (h, vip(VNI), n, VRRP_MAC4)
    return check_host_mac(tgen, hosts)


def test_change_on_a_running_set():
    """ipv6 to ipv4 and back on the running set: the instances restart,
    gw1 is the one master again, and the hosts' entries of the IPv4
    address stay on 00:00:5e:00:01:VRID."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=True)
    forget_vip(tgen)
    expect(check_host_mac, tgen)
    configure_all(tgen, af="ipv4")
    expect(check_classic, tgen, "gw1", count=60)
    expect(check_entries_kept, tgen)
    configure_all(tgen, af="ipv6")
    expect(check_over6, tgen, "gw1", count=60)
    expect(check_entries_kept, tgen)


def settled(sample):
    "Each family has one master and one backup in zebra."
    return all(
        sorted(sample[gw][fam] for gw in GATEWAYS) == ["Backup", "Master"]
        for fam in ("ipv4", "ipv6")
    )


def test_change_with_split_roles():
    """preempt false, gw1 master of IPv6 and backup of IPv4, gw2 the other
    way round (gw1's IPv4 device made again). ipv4/advertisement-family
    ipv6 set on gw1, then on gw2: once each commit is in, each family has
    one master again, and at no sample does zebra on either gateway hold
    IPv4 as served while the other does, longer than one hand-over. Which
    of the commit and zebra's new binding vrrpd hears first is not
    steered: a binding that disagrees with the configuration starts
    nothing in either order."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=True)
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    kw = {"vrrp": {"preempt": False}}
    try:
        configure_all(tgen, af="ipv4", **kw)
        expect(check_classic, tgen, "gw1", count=60)
        gw1.cmd_raises("ip link del %s" % VRRP_DEV4)
        expect(
            lambda: None
            if zebra_status(gw2)["ipv4"] == "Master"
            else "gw2: %s" % zebra_status(gw2),
            count=60,
        )
        add_macvlan(gw1, VRRP_DEV4, SVI, VRRP_MAC4, mode=VRRP_MODE)
        addr(gw1, VRRP_DEV4, vip(VNI) + "/32")
        split = {"gw1": {"ipv4": "Backup", "ipv6": "Master"}}
        split["gw2"] = {"ipv4": "Master", "ipv6": "Backup"}

        def check_split():
            got = {gw: zebra_status(tgen.gears[gw]) for gw in GATEWAYS}
            return None if got == split else "zebra %s, expected %s" % (got, split)

        expect(check_split, count=60)
        for gw in GATEWAYS:
            configure(tgen, gw, af="ipv6", **kw)
            samples = sample_roles(tgen, settled, read=zebra_status)
            assert settled(samples[-1]), "%s: not settled: %s" % (gw, samples[-1])
            assert not two_masters(samples, ("ipv4",)), "%s: two IPv4 masters: %s" % (
                gw,
                two_masters(samples, ("ipv4",)),
            )
    finally:
        configure_all(tgen, af="ipv6")
    expect(check_over6, tgen, "gw1", count=60)


DEVICE = {
    VRRP_DEV4: (VRRP_MAC4, [vip(VNI) + "/32"]),
    VRRP_DEV6: (VRRP_MAC6, [VLL + "/64", vip6(VNI) + "/128"]),
}


@pytest.mark.parametrize("dev", [VRRP_DEV4, VRRP_DEV6])
def test_missing_device(dev):
    """dev deleted on the master gw1: its IPv6 instance stays in
    initialize, state-detail names dev's MAC, gw1 advertises nothing and
    gw2 is master of both families. dev back, gw1 is master again."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=True)
    gw1 = tgen.gears["gw1"]
    mac, prefixes = DEVICE[dev]
    gw1.cmd_raises("ip link del %s" % dev)
    try:

        def check():
            oper = vrrp_oper(gw1)
            if (
                oper.get("ipv4-state") != "initialize"
                or oper.get("ipv6-state") != "initialize"
                or mac not in oper.get("state-detail", "")
            ):
                return "gw1: %s, expected initialize naming %s" % (oper, mac)
            oper = vrrp_oper(tgen.gears["gw2"])
            if oper.get("ipv4-state") != "master" or oper.get("ipv6-state") != "master":
                return "gw2: %s, expected master" % oper
            return None

        expect(check, count=60)
        adverts = capture_adverts(tgen, families=("ipv6",))
        assert set(senders(adverts, "ipv6")) == {
            link_local(tgen.gears["gw2"])[0]
        }, adverts
        assert not senders(adverts, "ipv4"), adverts
    finally:
        add_macvlan(gw1, dev, SVI, mac, mode=VRRP_MODE)
        for p in prefixes:
            addr(gw1, dev, p)
    expect(check_over6, tgen, "gw1", count=60)


@pytest.mark.parametrize("dev", [VRRP_DEV4, VRRP_DEV6])
def test_device_admin_down(dev):
    """dev set administratively down on the master gw1: its IPv6 instance,
    which elects for both families, is not bound and names dev, the set
    reads admin-down, both devices are held, and gw2 is master of both
    families, one IPv6 master at every sample. dev up again: gw1 is master
    of both again."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=True)
    configure_all(tgen, af="ipv6")
    expect(check_over6, tgen, "gw1", count=60)
    gw1 = tgen.gears["gw1"]
    gw1.cmd_raises("ip link set %s down" % dev)
    try:
        samples = sample_roles(
            tgen,
            lambda s: s["gw2"]["ipv6"] == "Master" and s["gw1"]["ipv6"] != "Master",
            families=("ipv6",),
        )
        assert not two_masters(samples, ("ipv6",)), two_masters(samples, ("ipv6",))
        expect(check_admin_down, gw1, dev, count=30)
        expect(check_over6, tgen, "gw2", other="initialize", count=60)
    finally:
        gw1.cmd_raises("ip link set %s up" % dev)
    expect(check_over6, tgen, "gw1", count=60)


#
# failover with ipv6
#


def admin(tgen, value):
    set_leaf(tgen.gears["gw1"], VNI, ADMIN_PATH, value)


@pytest.mark.parametrize("cause", ["admin-state", "vrrpd-killed", "zebra-restart"])
def test_failover(cause):
    """Both families move together. admin-state disable and vrrpd killed
    on the master gw1: gw2 is master of both, gw1 in initialize with both
    devices held; undone, gw1 is master again. zebra restarted on the
    backup gw2: gw1 stays master throughout and gw2 comes back as backup."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=True)
    configure_all(tgen, af="ipv6")
    expect(check_over6, tgen, "gw1", count=60)
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    if cause == "zebra-restart":
        kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
        try:
            assert vrrpd_instance(gw1, "ipv6").get("status") == "Master"
        finally:
            start_router_daemons(tgen, "gw2", ["zebra"])
        expect(check_over6, tgen, "gw1", count=60)
        return
    if cause == "admin-state":
        admin(tgen, "disable")
    else:
        gw1.net.killRouterDaemons(["vrrpd"])
    try:
        expect(check_over6, tgen, "gw2", other="initialize", count=60)
    finally:
        if cause == "admin-state":
            admin(tgen, "enable")
        else:
            error = gw1.net.startRouterDaemons(["vrrpd"], replay_config=False)
            assert error == "", error
    expect(check_over6, tgen, "gw1", count=60)
    assert vrrpd_instance(gw2, "ipv6").get("status") == "Backup"


@pytest.mark.parametrize("preempt", [True, False])
def test_preempt(preempt):
    """preempt true: gw1 below gw2's priority hands both families to gw2,
    back at its priority it takes them back. preempt false: gw1 below gw2's
    priority stays master; disabled and enabled again at its priority gw1
    comes back as backup and gw2 stays master until preempt is true again."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=True)
    kw = {"af": "ipv6", "vrrp": {"preempt": preempt}}
    configure_all(tgen, **kw)
    expect(check_over6, tgen, "gw1", count=60)
    if preempt:
        move_master(tgen, "gw2", kw)
        move_master(tgen, "gw1", kw)
        return
    configure(tgen, "gw1", priority=50, **kw)
    holds(check_over6, tgen, "gw1", seconds=5)
    configure(tgen, "gw1", **kw)
    admin(tgen, "disable")
    expect(check_over6, tgen, "gw2", other="initialize", count=60)
    admin(tgen, "enable")
    expect(check_over6, tgen, "gw2", count=60)
    holds(check_over6, tgen, "gw2", seconds=5)
    configure_all(tgen, af="ipv6")
    expect(check_over6, tgen, "gw1", count=60)


#
# the set with ipv6 as hosts and other sets see it
#


def test_hosts_forward_via_the_master():
    """h2 behind the backup and h3 behind leaf3 are routed to h4 by the
    master gw1 only, gw2 refuses none of the master's routes; after a
    failover h1 behind gw1 is routed by gw2 only."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=True)
    configure_all(tgen, af="ipv6")
    expect(check_over6, tgen, "gw1", count=60)
    for h in ("h2", "h3"):
        check_routed_by(tgen, h, "gw1")
    state = receive_state(tgen.gears["gw2"], VNI)
    assert not state.get("device-mac", 0), "gw2 refused as device-mac: %s" % state
    move_master(tgen, "gw2", {"af": "ipv6"})
    check_routed_by(tgen, "h1", "gw2")
    move_master(tgen, "gw1", {"af": "ipv6"})


def test_set_as_ra_source():
    """The set with ipv6 is the bridge domain's source of router
    advertisements: only the master sends, from vr100v6 with the set's
    link-local, and the sender follows a failover."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=True)
    kw = {"af": "ipv6", "ra": FAST, "ra_source": "gw"}
    configure_all(tgen, **kw)
    for to in ("gw1", "gw2", "gw1"):
        move_master(tgen, to, kw)
        node = tgen.gears[to]
        other = tgen.gears[[gw for gw in GATEWAYS if gw != to][0]]
        expect(
            check_ra_oper,
            node,
            VNI,
            "sending",
            oper_device=VRRP_DEV6,
            oper_source_address=VLL,
            count=60,
        )
        expect(check_ra_oper, other, VNI, "standby", oper_device=None)
        before = ra_sent(other, VNI)
        expect(check_ra_sent, node, VNI, ra_sent(node, VNI) + 2, count=60)
        assert ra_sent(other, VNI) == before, "%s sent" % other.name


@pytest.mark.parametrize("routes", ["mac", "none"])
def test_dual_stack_routes(routes):
    """advertise/routes mac and none on the dual stack set with ipv6,
    through a failover each way: mac, the master's bare MAC routes of both
    MACs; none, no route of the set; the delivery follows the master."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=True)
    kw = {"af": "ipv6", "advertise": {"routes": routes}}
    configure_all(tgen, **kw)
    expect(check_over6, tgen, "gw1", routes=routes, count=60)
    for to in ("gw2", "gw1"):
        move_master(tgen, to, kw, routes=routes)


# what each gateway advertises of aa and ex beside the vrrp set
MIXED = {"gw1": [AA_MAC], "gw2": [AA_MAC, EX_MAC]}


def check_others(tgen):
    """aa is advertised and delivered on both gateways, ex by EX_HOLDER
    alone, every host reaches the three sets' addresses."""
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
    for h in USERS:
        for a in (vip(VNI), AA_IP, EX_IP):
            r = ping(tgen.gears[h], a)
            if r:
                return "%s -> %s: %s" % (h, a, r)
    return None


def test_next_to_all_active_and_external_vrrp():
    """The set with ipv6, the all-active set aa and the external-vrrp set
    ex in one bridge domain: through a failover of the set each way aa
    stays on both gateways and ex on its holder."""
    tgen = _tgen()
    layout(tgen, v6=True, svi4=True)
    kw = {"af": "ipv6", "others": (AA_SET, EX_SET)}
    configure_all(tgen, **kw)
    for to in ("gw1", "gw2", "gw1"):
        move_master(tgen, to, kw, extra=MIXED)
        expect(check_others, tgen)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
