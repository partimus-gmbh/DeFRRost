#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The virtual MACs of a redundancy-mode vrrp set as configured with mac,
vrrp/ipv4/mac and vrrp/ipv6/mac, vrrpd on both gateways, gw1 at priority
150 and gw2 at 100, hosts h1 and h2 behind the gateways and h3 behind the
leaf.

- Per setting (mac for a set with one family, for one with a single master
  and for one that only advertises over IPv6, a MAC per family, IPv4 on the
  IPv6 device): one master, its advertisements, gratuitous ARP and neighbor
  advertisements leave with the set's MACs, the leaf has the master's routes
  of them, the backup's devices are protodown, without addresses and
  dropped, the hosts resolve and reach the addresses and are routed by the
  master, through a failover and back.
- A set with a custom MAC next to an all-active, an external-vrrp and a
  second vrrp set and an explicit unique MAC, and as the source of router
  advertisements, its IPv6 MAC custom and shared with IPv4.
- A set with the MAC of the SVI, which the kernel refuses to bring up.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen
from lib.topolog import logger

from vrrp_common import (
    GATEWAYS,
    HOSTS,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VLL,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MODE,
    VrrpCapture,
    access_port,
    add_macvlan,
    addr,
    capture_adverts,
    check_set_state,
    check_vteps,
    expect,
    irb_vrrp,
    local_fdb,
    node_dataplane,
    routed_devices,
    sample_roles,
    start,
    unique_mac,
    vip,
    vip6,
    vrrp_devices,
    vrrp_set,
)
from irb_edge_common import echo_routers, kernel_neigh, ping
from irb_ra_common import check_ra_oper, check_ra_sent, ra_sent
from vrrp_mac_common import (
    MAC_M,
    MAC_N,
    Layout,
    NeighCapture,
    Setting,
    check_mac_delivery,
    check_set,
    check_set_routes,
    configure,
    device_mac,
    drop_devices,
    make_devices,
    set_admin,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
# how long gw2 waits after a priority 0, seconds
SKEW = (256 - PRIORITY["gw2"]) / 256
USERS = ("h1", "h2", "h3")
H4 = ROUTED_HOST["h4"]["ip"]
FAST = {"max-interval": 4, "min-interval": 3}
M = MAC_M
N = MAC_N
V4 = ("ipv4",)
V6 = ("ipv6",)

SETTINGS = {
    # the VRRP MACs: what the custom ones are held to
    "auto-ipv4": Setting(Layout(families=V4)),
    "auto-dual": Setting(Layout()),
    "auto-over-ipv6": Setting(Layout(over6=True)),
    "mac-ipv4": Setting(Layout(M, families=V4), mac=M),
    "mac-ipv6": Setting(Layout(mac6=M, families=V6), mac=M),
    "mac-ipv4-over-ipv6": Setting(Layout(M, M, V4, over6=True), mac=M),
    "mac-dual-over-ipv6": Setting(Layout(M, M, over6=True), mac=M),
    "family-macs": Setting(Layout(M, N), mac4=M, mac6=N),
    "family-macs-over-ipv6": Setting(Layout(M, N, over6=True), mac4=M, mac6=N),
    "carrier-mac": Setting(Layout(None, N, V4, over6=True), mac6=N),
    "ipv4-as-auto-ipv6": Setting(
        Layout("00:00:5e:00:02:02", None, over6=True), mac4="ipv6"
    ),
    "ipv4-as-custom-ipv6": Setting(Layout(N, N, over6=True), mac4="ipv6", mac6=N),
}


def dataplane(node):
    if node.name not in GATEWAYS:
        node_dataplane(node)
        if node.name == "leaf3":
            access_port(node, "leaf3-eth2", ROUTED_VNI)
        return
    node_dataplane(node)
    vrrp_devices(node)
    routed_devices(node)
    # each test makes the devices of its layout
    drop_devices(node, (VRRP_DEV4, VRRP_DEV6))


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane, vrrpd=GATEWAYS, hosts=dict(HOSTS, **ROUTED_HOST))
    for i, h in enumerate(USERS):
        dev = "%s-eth0" % h
        host = tgen.gears[h]
        for knob in ("disable_ipv6=0", "accept_ra=0"):
            host.cmd_raises("sysctl -w net.ipv6.conf.%s.%s" % (dev, knob))
        addr(host, dev, "2001:db8:%d::%d/64" % (VNI, 21 + i))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# the devices and the set of a setting
#

# the devices of the set on each gateway now
DEVICES = {gw: [] for gw in GATEWAYS}


def apply_setting(tgen, setting, others=(), **irb):
    "Both gateways get the devices of setting, then the set gw with it."
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        configure(tgen, gw, [])
        drop_devices(node, DEVICES[gw])
        make_devices(node, setting.lay)
        DEVICES[gw] = list(setting.lay.devices())
        configure(tgen, gw, [setting.set(PRIORITY[gw])] + list(others), **irb)
    expect(check_set, tgen, "gw1", setting.lay, count=60)


def check_hosts(tgen, lay, hosts=USERS):
    "Each host reaches the set's addresses and has them at the MAC of their family."
    for h in hosts:
        for fam, a in (("ipv4", vip(VNI)), ("ipv6", vip6(VNI))):
            if fam not in lay.families:
                continue
            r = ping(tgen.gears[h], a)
            if r:
                return "%s -> %s: %s" % (h, a, r)
            n = kernel_neigh(tgen.gears[h], "%s-eth0" % h, a)
            if not n or n.get("lladdr") != lay.mac[fam]:
                return "%s: %s is %s, expected %s" % (h, a, n, lay.mac[fam])
    return None


def check_forwarding(tgen, lay, master):
    "Every host is routed to h4 by the master alone, over the set's IPv4 address."
    if "ipv4" not in lay.families:
        return
    other = [gw for gw in GATEWAYS if gw != master][0]
    for h in USERS:
        expect(ping, tgen.gears[h], H4)
        got = echo_routers(tgen, h, H4, "h4")
        assert got.get(unique_mac(master, ROUTED_VNI)), "%s: %s" % (h, got)
        assert not got.get(unique_mac(other, ROUTED_VNI)), "%s: %s" % (h, got)


def check_adverts(tgen, lay):
    "The advertisements on the wire leave with the MAC of the instance's device."
    fams = sorted({lay.elects(f) for f in lay.families})
    adverts = capture_adverts(tgen, families=fams)
    assert {a["family"] for a in adverts} == set(fams), adverts
    for a in adverts:
        assert a["mac"] == lay.mac[a["family"]] and a["vrid"] == lay.vrid, a


def check_announced(lay, arps, nas):
    """The announcements of a new master, from the capture's (ARP, NA): the
    ARP for the set's IPv4 address and the neighbor advertisements for its
    IPv6 one name the MAC of their family, as the frame's source too."""
    own4 = [a for a in arps if a[2] == vip(VNI)]
    own6 = [a for a in nas if a[1] == vip6(VNI)]
    if "ipv4" in lay.families:
        assert own4, "no ARP for %s: %s" % (vip(VNI), arps)
        assert {(a[0], a[1]) for a in own4} == {(lay.mac["ipv4"],) * 2}, own4
    if "ipv6" in lay.families:
        assert own6, "no neighbor advertisement for %s: %s" % (vip6(VNI), nas)
        assert {a[0] for a in own6} == {lay.mac["ipv6"]}, own6


def masters_at_once(samples, fams):
    "The samples with both gateways master of a family."
    return [
        s
        for s in samples
        if any(all(s[gw][f] == "Master" for gw in GATEWAYS) for f in fams)
    ]


def check_first_advert(lay, adverts, fams):
    """gw2's first advertisement leaves as it becomes master, its skew time
    after gw1's priority 0, not with its first timer a second later."""
    for fam in fams:
        mine = [a for a in adverts if a["family"] == fam and a["vrid"] == lay.vrid]
        left = [a["time"] for a in mine if a["priority"] == 0]
        took = [a["time"] for a in mine if a["priority"] == PRIORITY["gw2"]]
        assert left and took, "%s: %s" % (fam, mine)
        gap = took[0] - left[0]
        logger.info("%s: first advertisement %.2f s after priority 0", fam, gap)
        assert gap < SKEW + 0.75, "%s: %.2f s" % (fam, gap)


def through_failover(tgen, lay):
    """gw1's set is disabled: gw2 takes over, no sample shows two masters,
    and announces the MACs to every host at once. Enabled again gw1 takes the
    role back: gw2 leaves on gw1's first advertisement, which a sample can
    fall into, so one shows two masters at most, whatever the MACs are."""
    fams = sorted({lay.elects(f) for f in lay.families})
    caps = {h: NeighCapture(tgen.gears[h], "%s-eth0" % h) for h in USERS}
    wire = VrrpCapture(tgen.gears["h3"], "h3-eth0")
    seen = {}
    try:
        set_admin(tgen.gears["gw1"], "disable")
        samples = sample_roles(
            tgen, lambda s: set(s["gw2"].values()) == {"Master"}, families=fams
        )
        expect(check_set, tgen, "gw2", lay, other="initialize", count=60)
    finally:
        adverts = wire.stop()
        for h, cap in caps.items():
            seen[h] = cap.stop()
    both = masters_at_once(samples, fams)
    assert not both, "two masters: %s" % both
    for h, (arps, nas) in seen.items():
        logger.info("%s saw ARP %s, neighbor advertisements %s", h, arps, nas)
        check_announced(lay, arps, nas)
    check_first_advert(lay, adverts, fams)
    expect(check_hosts, tgen, lay)
    check_forwarding(tgen, lay, "gw2")

    set_admin(tgen.gears["gw1"], "enable")
    samples = sample_roles(
        tgen,
        lambda s: set(s["gw1"].values()) == {"Master"}
        and set(s["gw2"].values()) == {"Backup"},
        families=fams,
    )
    both = masters_at_once(samples, fams)
    logger.info("gw1 back: %d of %d samples with two masters", len(both), len(samples))
    assert len(both) <= 1, "two masters: %s" % both
    expect(check_set, tgen, "gw1", lay, count=60)


#
# tests
#


def test_evpn_convergence():
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


@pytest.mark.parametrize("name", list(SETTINGS))
def test_setting(name):
    "The set with one setting: roles, wire, routes, hosts, failover and back."
    tgen = _tgen()
    setting = SETTINGS[name]
    lay = setting.lay
    apply_setting(tgen, setting)
    expect(check_set_routes, tgen, "gw1", lay.macs(), duts=("spine", "leaf3"))
    check_adverts(tgen, lay)
    expect(check_hosts, tgen, lay)
    check_forwarding(tgen, lay, "gw1")
    through_failover(tgen, lay)
    expect(check_hosts, tgen, lay)
    check_forwarding(tgen, lay, "gw1")


OTHERS = {
    "aa": ("02:aa:00:00:02:01", "10.0.%d.2" % VNI),
    "ex": ("02:aa:00:00:02:02", "10.0.%d.4" % VNI),
    "gx": ("02:aa:00:00:02:03", "10.0.%d.5" % VNI),
}


def other_sets():
    "An all-active, an external-vrrp and a second vrrp set, each with its own mac."
    aa, ex, gx = (OTHERS[n] for n in ("aa", "ex", "gx"))
    second = vrrp_set(
        {"group-id": 7, "priority": 100}, name="gx", v6=False, ipv4=[gx[1]], mac=gx[0]
    )
    return (
        {"name": "aa", "mac": aa[0], "ipv4": [aa[1]]},
        {
            "name": "ex",
            "redundancy-mode": "external-vrrp",
            "mac": ex[0],
            "ipv4": [ex[1]],
        },
        second,
    )


def check_others(tgen):
    """aa serves on both gateways, ex on gw2, gx on one of them, hosts reach
    each address."""
    states = {}
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        r = check_set_state(node, VNI, "advertised", "anycast", "aa")
        r = r or check_set_state(
            node, VNI, "advertised" if gw == "gw2" else "standby", "anycast", "ex"
        )
        r = r or check_mac_delivery(node, OTHERS["ex"][0], gw == "gw2")
        if r:
            return r
        states[gw] = check_mac_delivery(node, OTHERS["gx"][0], True) is None
    if sorted(states.values()) != [False, True]:
        return "gx is served as %s" % states
    for h in USERS:
        for _, a in OTHERS.values():
            r = ping(tgen.gears[h], a)
            if r:
                return "%s -> %s: %s" % (h, a, r)
    return None


@pytest.mark.parametrize("name", ["family-macs", "mac-dual-over-ipv6"])
def test_next_to_other_sets(name):
    """The set with custom MACs beside the other kinds of sets, each with a
    custom MAC too, and an explicit unique MAC, through a failover."""
    tgen = _tgen()
    setting = SETTINGS[name]
    devs = {"aa": "aa%d" % VNI, "ex": "ex%d" % VNI, "gx": "gx%d" % VNI}
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        for n, dev in devs.items():
            add_macvlan(node, dev, SVI, OTHERS[n][0], mode=VRRP_MODE)
        addr(node, devs["aa"], OTHERS["aa"][1] + "/32")
        local_fdb(node, OTHERS["aa"][0], VNI)
        if gw == "gw2":
            addr(node, devs["ex"], OTHERS["ex"][1] + "/32")
    try:
        apply_setting(tgen, setting, others=other_sets())
        for gw in GATEWAYS:
            sets = [setting.set(PRIORITY[gw])] + list(other_sets())
            unique = dict(irb_vrrp(gw)["unique"], mac=unique_mac(gw, VNI))
            configure(tgen, gw, sets, unique=unique)
        expect(check_set, tgen, "gw1", setting.lay, count=60)
        expect(check_others, tgen, count=60)
        through_failover(tgen, setting.lay)
        expect(check_others, tgen, count=60)
    finally:
        for gw in GATEWAYS:
            configure(tgen, gw, [setting.set(PRIORITY[gw])])
            drop_devices(tgen.gears[gw], devs.values())


@pytest.mark.parametrize("name", ["family-macs", "ipv4-as-custom-ipv6"])
def test_source_of_router_advertisements(name):
    """The set is the bridge domain's source of router advertisements: only
    the master sends, from the device with the IPv6 MAC, and the sender
    follows a failover."""
    tgen = _tgen()
    setting = SETTINGS[name]
    ra = {
        "router-advertisement": dict(FAST, source={"anycast": "gw"}),
        "advertise-router-flag": "enable",
    }
    apply_setting(tgen, setting, **ra)
    for master in ("gw1", "gw2"):
        if master == "gw2":
            set_admin(tgen.gears["gw1"], "disable")
            expect(check_set, tgen, "gw2", setting.lay, other="initialize", count=60)
        node = tgen.gears[master]
        other = tgen.gears["gw2" if master == "gw1" else "gw1"]
        expect(
            check_ra_oper,
            node,
            VNI,
            "sending",
            oper_device=setting.lay.dev["ipv6"],
            oper_source_address=VLL,
            count=60,
        )
        expect(check_ra_oper, other, VNI, "standby", oper_device=None)
        before = ra_sent(other, VNI)
        expect(check_ra_sent, node, VNI, ra_sent(node, VNI) + 2, count=60)
        assert ra_sent(other, VNI) == before, "%s sent" % other.name
    set_admin(tgen.gears["gw1"], "enable")
    expect(check_set, tgen, "gw1", setting.lay, count=60)


def test_mac_of_the_svi():
    """vrrp/ipv4/mac is the SVI's own MAC, which the commit does not know with
    unique/mac auto: the kernel refuses it for the macvlan and refuses to
    bring one up that was made with it, and the set names the device as
    administratively down. gw2 serves."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    apply_setting(tgen, SETTINGS["mac-ipv4"])
    mac = device_mac(gw1, SVI)
    lay = Layout(mac, families=V4)
    drop_devices(gw1, DEVICES["gw1"])
    add_macvlan(gw1, VRRP_DEV4, SVI, MAC_M, up=False, mode=VRRP_MODE)
    out = gw1.run("ip link set %s address %s" % (VRRP_DEV4, mac))
    assert "in use" in out.lower(), out
    drop_devices(gw1, [VRRP_DEV4])
    gw1.cmd_raises(
        "ip link add link %s name %s address %s type macvlan mode %s"
        % (SVI, VRRP_DEV4, mac, VRRP_MODE)
    )
    gw1.cmd_raises("ip link set %s master t10" % VRRP_DEV4)
    configure(tgen, "gw1", [Setting(lay, mac4=mac).set(PRIORITY["gw1"])])
    out = gw1.run("ip link set dev %s up" % VRRP_DEV4)
    assert "busy" in out.lower() or "in use" in out.lower(), out
    expect(
        check_set_state,
        gw1,
        VNI,
        "admin-down",
        "anycast",
        "gw",
        detail="%s is administratively down" % VRRP_DEV4,
    )
    expect(
        check_set_routes,
        tgen,
        "gw2",
        SETTINGS["mac-ipv4"].lay.macs(),
        count=60,
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
