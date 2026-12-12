#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
IPv6 and dual stack of a redundancy-mode vrrp set, vrrpd on both gateways
at equal priority.

The IPv6 instance of a set sends its advertisements from the SVI's
link-local through the set's IPv6 macvlan (RFC 5798 section 5.1.2.1: the
link-local of the interface the packet is sent from; the macvlans of the
two gateways share theirs, the set's link-local). The set's link-local is
the first address of the advertisement (section 5.2.9). At equal
priorities a backup does not take over from a master (section 6.4.2), and
two masters settle by the higher source address (section 6.4.3), per
family: the SVI's unique IPv4 address for IPv4, the SVI's link-local for
IPv6. With the macvlan's link-local as source both stay master. The
families elect separately: with only the IPv6 advertisements dropped
between the gateways, only IPv6 has two masters, the oper state and the
routes show it per family. A set with IPv6 addresses only has no IPv4
instance.
"""

import ipaddress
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
    FAMILIES,
    GATEWAYS,
    GROUP_ID,
    ROOT,
    ROUTED_VNI,
    SVI,
    VLL,
    VMAC4_200,
    VNI,
    VPLS,
    VRRP_MAC4,
    VRRP_MAC6,
    bd,
    capture_adverts,
    check_master,
    check_role,
    check_routes,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    link_local,
    node_dataplane,
    senders,
    set_leaf,
    start,
    unique_ip,
    vip,
    vip6,
    vrrp_oper,
    vrrp_set,
    vrrpd_instance,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ADMIN_PATH = "irb/anycast[name=gw]/vrrp/admin-state"

# the VRRP advertisements between the gateways, on their VXLAN port
DROP = {
    "ipv4": "protocol ip pref 8 u32 match ip protocol 112 0xff action drop",
    "ipv6": "protocol ipv6 pref 9 u32 match ip6 protocol 112 0xff action drop",
}


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def source(tgen, gw, family):
    "The source address of gw's advertisements of family."
    if family == "ipv4":
        return unique_ip(gw, VNI)
    return link_local(tgen.gears[gw])[0]


def winner(tgen, family):
    "The gateway with the higher source address of family."
    return max(GATEWAYS, key=lambda gw: ipaddress.ip_address(source(tgen, gw, family)))


def winners(tgen, families=FAMILIES):
    return {fam: winner(tgen, fam) for fam in families}


def check_one_master(tgen, families=FAMILIES):
    """Exactly one gateway is master of each family, the other backup,
    whichever it is: check_master() for them."""
    masters = {}
    for fam in families:
        got = [
            gw
            for gw in GATEWAYS
            if vrrp_oper(tgen.gears[gw]).get("%s-state" % fam) == "master"
        ]
        if len(got) != 1:
            return "%s masters: %s" % (fam, got)
        masters[fam] = got[0]
    return check_master(tgen, masters)


def current_masters(tgen, families=FAMILIES):
    expect(check_one_master, tgen, families, count=60)
    return {
        fam: next(
            gw
            for gw in GATEWAYS
            if vrrp_oper(tgen.gears[gw]).get("%s-state" % fam) == "master"
        )
        for fam in families
    }


def check_source(tgen, gw):
    "vrrpd on gw takes the SVI's link-local as the IPv6 source."
    got = vrrpd_instance(tgen.gears[gw], "ipv6").get("primaryAddress")
    want = source(tgen, gw, "ipv6")
    if got != want:
        return "%s: IPv6 source %s, expected the link-local of %s %s" % (
            gw,
            got,
            SVI,
            want,
        )
    return None


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "Both gateways take the dual stack set at the default priority."
    tgen = _tgen()
    for gw in GATEWAYS:
        edit_ok(tgen.gears[gw], "merge", ROOT, gateway_services(gw))
    for gw in GATEWAYS:
        assert link_local(tgen.gears[gw]), "%s: no link-local on %s" % (gw, SVI)


def drop_adverts(node, families=FAMILIES, add=True):
    "Drop (add) or pass the advertisements of families node receives over VXLAN."
    if add:
        node.cmd_raises("tc qdisc add dev vxlan0 clsact")
        for fam in families:
            node.cmd_raises("tc filter add dev vxlan0 ingress %s" % DROP[fam])
    else:
        node.cmd_raises("tc qdisc del dev vxlan0 clsact")


def check_masters_everywhere(tgen, families):
    for gw in GATEWAYS:
        r = check_role(tgen.gears[gw], "master", families)
        if r:
            return r
    return None


def test_equal_priorities_tie_break():
    """Equal priorities: a backup does not preempt a master of the same
    priority (RFC 5798 section 6.4.2), two masters settle by the source
    address (section 6.4.3). The advertisements dropped both ways make
    both gateways master of both families; passed again, the gateway with
    the higher SVI address stays master of IPv4 and the one with the
    higher SVI link-local of IPv6."""
    tgen = _tgen()
    current_masters(tgen)
    for gw in GATEWAYS:
        drop_adverts(tgen.gears[gw])
    try:
        expect(check_masters_everywhere, tgen, FAMILIES, count=60)
    finally:
        for gw in GATEWAYS:
            drop_adverts(tgen.gears[gw], add=False)
    expect(check_master, tgen, winners(tgen), count=60)


def test_ipv6_source_is_the_svi_link_local():
    """The IPv6 master sends from its SVI's link-local (the SVIs' differ,
    vrrpd binds the source when it sends). On the wire: from the VRRP MAC
    of IPv6, the set's link-local first, then its address. IPv4 sends
    from the SVI's unique address."""
    tgen = _tgen()
    assert source(tgen, "gw1", "ipv6") != source(tgen, "gw2", "ipv6")
    expect(check_source, tgen, winner(tgen, "ipv6"), count=60)
    adverts = capture_adverts(tgen)
    sources = {
        fam: {source(tgen, gw, fam) for gw in GATEWAYS} for fam in ("ipv4", "ipv6")
    }
    for fam in FAMILIES:
        got = senders(adverts, fam)
        assert got, "no %s advertisement on h1: %s" % (fam, adverts)
        assert set(got) <= sources[fam], "%s sources %s, expected some of %s" % (
            fam,
            sorted(got),
            sorted(sources[fam]),
        )
    for a in adverts:
        assert a["vrid"] == GROUP_ID, a
        if a["family"] == "ipv6":
            assert a["mac"] == VRRP_MAC6, a
            assert a["addrs"] == [VLL, vip6(VNI)], a
        else:
            assert a["mac"] == VRRP_MAC4, a
            assert a["addrs"] == [vip(VNI)], a


def test_one_advertiser_per_family():
    """At equal priority one gateway is master of each family, the other
    backup. On the wire only the master advertises, per family, at
    priority 100."""
    tgen = _tgen()
    masters = current_masters(tgen)
    adverts = capture_adverts(tgen)
    for fam in FAMILIES:
        got = senders(adverts, fam)
        assert set(got) == {
            source(tgen, masters[fam], fam)
        }, "%s: advertisements from %s, expected only %s's" % (
            fam,
            sorted(got),
            masters[fam],
        )
        for a in got[source(tgen, masters[fam], fam)]:
            assert a["priority"] == 100, a


def test_no_link_local_on_the_svi():
    """Without a link-local on its SVI the IPv6 instance of a gateway does
    not start: initialize with the reason, the other gateway is IPv6
    master. The link-local back, it starts and the election is as before."""
    tgen = _tgen()
    masters = current_masters(tgen)
    loser = next(gw for gw in GATEWAYS if gw != masters["ipv6"])
    node = tgen.gears[loser]
    ll = link_local(node)[0]
    node.cmd_raises("ip -6 addr del %s/64 dev %s" % (ll, SVI))
    set_leaf(node, VNI, ADMIN_PATH, "disable")
    set_leaf(node, VNI, ADMIN_PATH, "enable")

    def check():
        oper = vrrp_oper(node)
        if oper.get("ipv6-state") != "initialize":
            return "%s: %s" % (loser, oper)
        if "No IPv6 link-local on the base interface" not in oper.get(
            "state-detail", ""
        ):
            return "%s: state-detail %s" % (loser, oper)
        return check_role(tgen.gears[masters["ipv6"]], "master", ("ipv6",))

    try:
        expect(check)
    finally:
        node.cmd_raises("ip -6 addr add %s/64 dev %s" % (ll, SVI))
    expect(check_master, tgen, masters, count=60)


def check_two_ipv6_masters(tgen, masters):
    """Both gateways are IPv6 master and send the IPv6 routes, IPv4 has
    one master."""
    spine = tgen.gears["spine"]
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        oper = vrrp_oper(node)
        want = {
            "ipv4-state": "master" if gw == masters["ipv4"] else "backup",
            "ipv6-state": "master",
        }
        got = {k: oper.get(k) for k in want}
        if got != want:
            return "%s: %s, expected %s" % (gw, got, want)
        macs = {ROUTED_VNI: [VMAC4_200], VNI: [VRRP_MAC6]}
        if gw == masters["ipv4"]:
            macs[VNI].append(VRRP_MAC4)
        r = check_routes(spine, node, macs)
        if r:
            return r
    return None


def test_only_ipv6_advertisements_lost():
    """The IPv6 advertisements dropped between the gateways: both become
    IPv6 master and both advertise the set's IPv6 MAC, IPv4 keeps one
    master. Passed again, the higher link-local is the one IPv6 master,
    IPv4 kept its master throughout."""
    tgen = _tgen()
    masters = current_masters(tgen)
    for gw in GATEWAYS:
        drop_adverts(tgen.gears[gw], ("ipv6",))
    try:
        expect(check_two_ipv6_masters, tgen, masters, count=60)
    finally:
        for gw in GATEWAYS:
            drop_adverts(tgen.gears[gw], add=False)
    masters["ipv6"] = winner(tgen, "ipv6")
    expect(check_master, tgen, masters, count=60)


def replace_set(node, new):
    "The set gw of VNI 100 goes, new takes its place."
    edit_ok(node, "remove", VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']")
    edit_ok(node, "merge", ROOT, gateway_services(node.name, sets=[new]))


def test_ipv6_only_set():
    """A set with IPv6 addresses only: no IPv4 instance and no ipv4-state
    or ipv4-version, one IPv6 master, only IPv6 advertisements of the
    group on the wire."""
    tgen = _tgen()
    for gw in GATEWAYS:
        replace_set(tgen.gears[gw], vrrp_set(v4=False))

    def check():
        for gw in GATEWAYS:
            oper = vrrp_oper(tgen.gears[gw])
            if "ipv4-state" in oper or "ipv4-version" in oper:
                return "%s: %s, expected no IPv4 instance" % (gw, oper)
        return check_one_master(tgen, ("ipv6",))

    expect(check, count=60)
    master = current_masters(tgen, ("ipv6",))["ipv6"]
    adverts = capture_adverts(tgen, families=("ipv6",))
    assert set(senders(adverts, "ipv6")) == {source(tgen, master, "ipv6")}, adverts
    assert not senders(adverts, "ipv4"), adverts
    for gw in GATEWAYS:
        assert vrrpd_instance(tgen.gears[gw], "ipv4").get("status") == "Initialize"
    # the dual stack set again
    for gw in GATEWAYS:
        replace_set(tgen.gears[gw], vrrp_set())
    expect(check_one_master, tgen, count=60)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
