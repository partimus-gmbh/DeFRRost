#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The ARP/ND extended community (RFC 9047) on the MAC/IP routes the leaves
send, octet by octet, with ExaBGP 6 as the receiver (irb_wire_common.py).

Layout: the standard wire layout of test_irb_wire.py (bd100 in mode 2 with
anycast set gw on macvlans, its MAC auto, bd200 in mode 1 with anycast set
gw on the SVI, its MAC configured), and two hosts: h1 in bd100 behind
leaf1, a plain host (IPv6 forwarding off, its NAs without R), h2 in bd200
behind leaf2, an IPv6 router (forwarding on, the topotest default, its NAs
with R).

What a route must carry, per RFC 9047 2 and 3.1 (irb_wire_common.arp_nd()):
- An IRB route is a configured binding: one ARP/ND community with I set,
  on IPv6 R from advertise-router-flag and O 1, except an anycast set's
  O, on IPv4 R and O 0.
- A host's IPv6 route: one community with the R of its NAs, O 1, I 0. Its
  IPv4 and MAC-only routes carry none.
- An anycast set's O with anycast-override-flag unset (auto): 1 for every
  set: the model's anycast set has the same MAC on
  every node (RFC 9135 4.1 option 1), so no host can be told a second
  MAC for the address. auto_override() holds that rule. disable makes it
  0, enable 1, at the node, the domain, the bridge domain or the set
  (irb/anycast/advertise/override-flag), the most specific wins.
- evpn/arp-nd-community/send at the node, the domain or the bridge
  domain, the most specific wins: none (no route carries one),
  gateway-only (the IRB routes), always (unset: the IRB routes and the
  hosts' IPv6 routes).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_edge_common import (
    HOSTS,
    VLL,
    VPLS,
    VMAC4,
    VMAC6,
    access_port,
    any_mac,
    bd,
    check_oper_setting,
    check_vteps,
    bd_evpn_oper,
    edit_ok,
    effective,
    expect,
    set_leaf,
    set_levels,
    vip,
    vip6,
)
from irb_wire_common import (
    LEAVES,
    LL200,
    VNIS,
    apply,
    arp_nd,
    check_wire,
    dataplane,
    expected,
    macip_routes,
    macip_want,
    rd_of,
    setup_wire,
    start_exabgp,
    teardown_wire,
)
from test_irb_wire_symmetric import HOST_IP6, host_on

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

# {host: (leaf, vni, mac, [ip], router)} of the hosts the leaves have
# learnt, router when the host's NAs carry R
hosts = {}


def setup_module(mod):
    setup_wire(mod, dataplane)


def teardown_module(_mod):
    teardown_wire()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# what a leaf must send
#


def auto_override(vni):
    """O of the anycast set of vni with anycast-override-flag auto: 1 for
    every set, its MAC auto (bd100's gw) or configured (bd200's gw)."""
    return True


def want_of(leaf, mode="always", router_flag=None, override=auto_override):
    """Everything leaf must send: its IRB routes and IMET routes as
    expected() has them, with the ARP/ND community of mode (one for all
    VNIs, or {vni: mode}), and the routes of the hosts it has learnt.
    override(vni) is the O of the anycast set of vni."""
    want = expected(leaf, router_flag)
    rds = {vni: rd_of(leaf, vni) for vni in VNIS}
    router = router_flag == "enable"
    modes = mode if isinstance(mode, dict) else {vni: mode for vni in VNIS}
    for vni, mac, ip, kind in macip_routes(leaf):
        o = override(vni) if kind == "anycast" else True
        nd = arp_nd(ip, kind, modes[vni], router=router, override=o)
        want.update(macip_want(rds[vni], vni, mac, ip, nd=nd))
    for hleaf, vni, mac, ips, hrouter in hosts.values():
        if hleaf != leaf:
            continue
        want.update(macip_want(rds[vni], vni, mac, None, static=False))
        for ip in ips:
            nd = arp_nd(ip, "host", modes[vni], router=hrouter)
            want.update(macip_want(rds[vni], vni, mac, ip, static=False, nd=nd))
    return want


def refresh_hosts():
    """Each learnt host speaks again and its leaf has its addresses: the
    kernel deletes a neighbor nobody used for 60 s once the machine holds
    many, so a check after this waits 30 s at most."""
    tgen = get_topogen()
    for host, (hleaf, vni, _, _, _) in hosts.items():
        host_on(tgen.gears[host], tgen.gears[hleaf], vni)


def check_sends(**kwargs):
    "Both leaves send exactly what want_of(leaf, **kwargs) has."
    refresh_hosts()
    for leaf in LEAVES:
        want = want_of(leaf, **kwargs)
        expect(check_wire, leaf, want, count=30)
        logger.info("%s sends, as expected: %d routes", leaf, len(want))


#
# tests
#


def test_evpn_convergence():
    """Both leaves see each other as remote VTEP, take the configuration,
    have ExaBGP as an established neighbor, and h1 and h2 are learnt by
    their leaves."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    apply()
    start_exabgp()
    tgen.gears["h1"].cmd_raises("sysctl -w net.ipv6.conf.all.forwarding=0")
    for host in ("h1", "h2"):
        h = tgen.gears[host]
        h.cmd_raises("ip -6 addr add %s/64 dev %s-eth0 nodad" % (HOST_IP6[host], host))
        hleaf, vni = HOSTS[host]["leaf"], HOSTS[host]["vni"]
        access_port(tgen.gears[hleaf], "%s-eth1" % hleaf, vni)
    for host in ("h1", "h2"):
        hleaf, vni = HOSTS[host]["leaf"], HOSTS[host]["vni"]
        mac, ips = host_on(tgen.gears[host], tgen.gears[hleaf], vni)
        hosts[host] = (hleaf, vni, mac, ips, host == "h2")


def test_default_irb_routes():
    """Nothing set (arp-nd-community always, advertise-router-flag
    disable): every IRB route carries one ARP/ND community, I set, R 0, O
    1 on the unique IPv6 routes and as auto_override() on the anycast IPv6
    routes, R and O 0 on IPv4 (RFC 9047 3.1)."""
    _tgen()
    apply()
    check_sends()


def check_only(keep, **kwargs):
    """Both leaves send the routes want_of(leaf, **kwargs) has for which
    keep(mac, ip) is true, exactly. The other routes are left out of the
    comparison: a test of one kind of route fails at its own routes."""
    refresh_hosts()
    for leaf in LEAVES:
        want = {
            k: v
            for k, v in want_of(leaf, **kwargs).items()
            if k[0] == wire.MACIP and keep(k[3], k[4])
        }
        expect(
            check_wire,
            leaf,
            want,
            ignore=lambda r: r.get("type") != wire.MACIP
            or not keep(r.get("mac"), r.get("ip")),
            count=30,
        )


def host_macs():
    return {mac for _, _, mac, _, _ in hosts.values()}


def test_default_irb_routes_router_flag():
    """advertise-router-flag enable: R on the IPv6 IRB routes, with I and
    O as without it, and back to R 0 when it is unset again. Only the IPv6
    IRB routes are compared here."""
    _tgen()

    def irb6(mac, ip):
        return mac not in host_macs() and bool(ip) and ":" in ip

    apply("enable")
    check_only(irb6, router_flag="enable")
    apply()
    check_only(irb6)


def test_default_host_routes():
    """A learnt host's IPv6 routes, global and link-local, carry one
    ARP/ND community with the R of its NAs and O 1: h1 (a plain host) R 0,
    h2 (a router) R 1. Their IPv4 and MAC-only routes carry none (RFC 9047
    3.1, MUST for IPv6, MAY for IPv4). Only the hosts' routes are compared
    here."""
    _tgen()
    check_only(lambda mac, ip: mac in host_macs())


def test_anycast_override_auto():
    """anycast-override-flag unset is auto: O 1 on the IPv6 routes of
    both anycast sets, bd100's (MAC auto, 00:00:5e:00:02:01 for IPv6) and
    bd200's (MAC configured, RFC 9135 4.1 option 1: the same MAC on every
    node). Their IPv4 routes carry O 0 (RFC 9047 3.1). Only the anycast
    routes are compared here."""
    _tgen()
    sets = {VMAC4, VMAC6, any_mac(200)}
    for leaf in LEAVES:
        rds = {vni: rd_of(leaf, vni) for vni in VNIS}
        want = {}
        for vni, mac, ip, o in (
            (100, VMAC6, vip6(100), True),
            (100, VMAC6, VLL, True),
            (100, VMAC4, vip(100), False),
            (200, any_mac(200), vip6(200), True),
            (200, any_mac(200), LL200, True),
            (200, any_mac(200), vip(200), False),
        ):
            nd = arp_nd(ip, "anycast", override=o)
            want.update(macip_want(rds[vni], vni, mac, ip, nd=nd))
        expect(
            check_wire,
            leaf,
            want,
            ignore=lambda r: r.get("mac") not in sets,
            count=30,
        )


def set_both(path, values):
    "evpn/<path> at each level of values, on both leaves."
    tgen = get_topogen()
    for leaf in LEAVES:
        set_levels(tgen.gears[leaf], path, values)


# (global, domain, bd100) states of evpn/arp-nd-community/send, each value
# at each level. bd200 has no bridge domain value.
SEND_STATES = [
    ("none", None, None),
    ("gateway-only", None, None),
    ("none", "always", None),
    ("always", "none", None),
    ("none", "gateway-only", "always"),
    (None, "always", "none"),
    (None, "none", "gateway-only"),
    (None, None, None),
]


def test_send_levels():
    """evpn/arp-nd-community/send at the node, the domain and bd100, set
    alike on both leaves: in each state every route of both leaves is as
    the value in use for its bridge domain says (want_of()), the IRB's
    routes and the hosts' routes alike, and oper-send and send-origin of
    both bridge domains say the value and its level."""
    tgen = _tgen()
    for glob, domain, bridge in SEND_STATES:
        values = {"global": glob, "domain": domain, "bridge-domain": bridge}
        set_both("arp-nd-community/send", values)
        modes = {
            100: effective(values, default="always"),
            200: effective(values, ("global", "domain"), default="always"),
        }
        for leaf in LEAVES:
            for vni, (value, origin) in modes.items():
                expect(
                    check_oper_setting,
                    tgen.gears[leaf],
                    vni,
                    "arp-nd-community",
                    "oper-send",
                    value,
                    "send-origin",
                    origin,
                    count=15,
                )
        logger.info("send %s", modes)
        check_sends(mode={vni: m[0] for vni, m in modes.items()})


SET_OVERRIDE = "irb/anycast[name=gw]/advertise/override-flag"


def set_set_override(value):
    "irb/anycast/advertise/override-flag of bd100's set gw, on both leaves."
    tgen = get_topogen()
    for name in LEAVES:
        leaf = tgen.gears[name]
        if value is None:
            edit_ok(
                leaf,
                "remove",
                VPLS.format(bd(100))
                + "/irb/anycast[name='gw']/advertise/override-flag",
            )
        else:
            set_leaf(leaf, 100, SET_OVERRIDE, value)


def check_anycast_o(leaf, o):
    """leaf (its name) sends the routes of both anycast sets with the O of o[vni] on
    IPv6, O 0 on IPv4."""
    rds = {vni: rd_of(leaf, vni) for vni in VNIS}
    want = {}
    for vni, mac, ip in (
        (100, VMAC6, vip6(100)),
        (100, VMAC6, VLL),
        (100, VMAC4, vip(100)),
        (200, any_mac(200), vip6(200)),
        (200, any_mac(200), LL200),
        (200, any_mac(200), vip(200)),
    ):
        nd = arp_nd(ip, "anycast", override=o[vni])
        want.update(macip_want(rds[vni], vni, mac, ip, nd=nd))
    sets = {VMAC4, VMAC6, any_mac(200)}
    return check_wire(leaf, want, ignore=lambda r: r.get("mac") not in sets)


def check_anycast_oper(leaf, vni, o, origin):
    "The anycast list entry gw of vni says O o from origin."
    sets = bd_evpn_oper(leaf, vni).get("arp-nd-community", {}).get("anycast", [])
    have = [s for s in sets if s.get("name") == "gw"]
    if (
        not have
        or have[0].get("oper-override-flag") is not o
        or have[0].get("override-flag-origin") != origin
    ):
        return "%s %s anycast gw: %s, expected O %s from %s" % (
            leaf.name,
            bd(vni),
            have,
            o,
            origin,
        )
    return None


# (global, domain, bd100, bd100's set gw) states of anycast-override-flag
# and the set's override-flag, each value at each level
OVERRIDE_STATES = [
    ("disable", None, None, None),
    ("enable", None, None, None),
    ("auto", None, None, None),
    ("disable", "enable", None, None),
    ("disable", "auto", None, None),
    ("enable", "disable", None, None),
    (None, "disable", "enable", None),
    (None, "disable", "auto", None),
    (None, "enable", "disable", None),
    (None, None, "disable", "enable"),
    (None, None, "disable", "auto"),
    (None, None, "enable", "disable"),
    (None, None, None, None),
]


def test_anycast_override_levels():
    """anycast-override-flag at the node, the domain and bd100, and the
    override-flag of bd100's set gw, alike on both leaves: the most
    specific level decides the O of each set's IPv6 routes, auto and
    enable 1, disable 0, IPv4 0 whatever. The bridge domain's oper value
    and origin and the set's entry in its anycast list say the same. Only
    the anycast routes are compared."""
    tgen = _tgen()
    path = "arp-nd-community/anycast-override-flag"
    for glob, domain, bridge, aset in OVERRIDE_STATES:
        values = {"global": glob, "domain": domain, "bridge-domain": bridge}
        set_both(path, values)
        set_set_override(aset)
        dom = {
            100: effective(values, default="auto"),
            200: effective(values, ("global", "domain"), default="auto"),
        }
        used = dict(dom)
        if aset is not None:
            used[100] = (aset, "anycast-set")
        o = {vni: used[vni][0] != "disable" for vni in VNIS}
        for name in LEAVES:
            leaf = tgen.gears[name]
            for vni in VNIS:
                expect(
                    check_oper_setting,
                    leaf,
                    vni,
                    "arp-nd-community",
                    "oper-anycast-override-flag",
                    dom[vni][0],
                    "anycast-override-flag-origin",
                    dom[vni][1],
                    count=15,
                )
                expect(check_anycast_oper, leaf, vni, o[vni], used[vni][1], count=15)
            expect(check_anycast_o, name, o, count=30)
        logger.info("override %s: O %s", used, o)


def test_router_flag_with_settings():
    """advertise-router-flag enable together with the settings that act on
    the same flags octet: with anycast-override-flag disable the IPv6
    anycast routes carry R and I without O, the unique ones R, O and I.
    With send none R goes with the community, with gateway-only it stays
    on the IRB routes. Only the IPv6 IRB routes are compared."""
    _tgen()

    def irb6(mac, ip):
        return mac not in host_macs() and bool(ip) and ":" in ip

    apply("enable")
    set_both("arp-nd-community/anycast-override-flag", {"global": "disable"})
    check_only(irb6, router_flag="enable", override=lambda vni: False)
    for mode in ("none", "gateway-only"):
        set_both("arp-nd-community/send", {"global": mode})
        check_only(irb6, router_flag="enable", mode=mode, override=lambda vni: False)
    apply()
    check_only(irb6)
