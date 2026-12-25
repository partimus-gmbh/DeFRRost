#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Router advertisements of a bridge domain with a redundancy-mode vrrp set,
vrrpd on both gateways, gw1 at priority 150 (master), gw2 at 100 (backup).
h1 behind gw1, h2 behind gw2 and h3 behind leaf3 accept advertisements.

Matrix:
- The vrrp set as the source (the only set of the bridge domain): only the
  IPv6 master sends, from the set's macvlan vr100v6 with the set's
  link-local and MAC, and the backup reads send-state standby. On the
  fabric (leaf3's underlay port) every advertisement comes from the
  master's VTEP. A failover by priority moves the sender to gw2 and back:
  no gateway announces a departure, every host keeps exactly one default
  router, the set's link-local at the set's IPv6 MAC.
- Another set as the source: the unique set (every gateway its own router
  on its SVI) and an all-active set ra (IPv6 only, its own macvlan, MAC
  and link-local). A VRRP failover moves nothing: both gateways keep
  sending and the hosts keep the same routers.
- No router-advertisement container: no advertisement reaches any host
  through a VRRP failover and back, and zebra's interface sender of the
  set's IPv6 macvlan sent none (vrrpd does not switch it on for the set).
- A dual stack source set with vrrp/ipv4/version 2 (IPv4 advertisements of
  version 2 and IPv6 of version 3 on the wire): an IPv4 failover alone
  (gw1's IPv4 macvlan removed, IPv6 stays on gw1) moves no advertisement.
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

from vrrp_common import (
    GATEWAYS,
    NODE_LO,
    ROOT,
    SVI,
    VLL,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MAC6,
    VRRP_MODE,
    add_macvlan,
    addr,
    capture_adverts,
    check_master,
    check_role,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    irb_routed,
    irb_vrrp,
    local_fdb,
    node_dataplane,
    senders,
    start,
    unique_mac,
    vip,
    vrrp_set,
    VRRP_MAC4,
)
from irb_edge_common import eui64_ll, keep_bgp, services, vpls
from irb_ra_common import (
    Capture,
    check_ra_oper,
    check_ra_sent,
    check_routers,
    is_final,
    ra_sent,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
USERS = ("h1", "h2", "h3")
FAST = {"max-interval": 4, "min-interval": 3}

# the all-active set ra of the bridge domain: IPv6 only, on its own macvlan
RA_ID = 32
RA_MAC = "00:00:5e:00:02:%02x" % RA_ID
RA_DEV = "ra%d" % VNI
RA_LL = "fe80::20"


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
        dev = add_macvlan(node, RA_DEV, SVI, RA_MAC, mode=VRRP_MODE)
        addr(node, dev, RA_LL + "/64")
        local_fdb(node, RA_MAC, VNI)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane, vrrpd=GATEWAYS)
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


def configure(tgen, gw, ra=None, source=None, vrrp=None, ra_set=False, priority=None):
    """The whole frr-services configuration of gw in one commit: the vrrp
    set at priority (gw's own unless given) with vrrp's further leaves, the all-active set ra
    when ra_set, router advertisements ra (None: no container) from source
    (None: unset, 'unique' or a set's name)."""
    node = tgen.gears[gw]
    sets = [vrrp_set(dict({"priority": priority or PRIORITY[gw]}, **(vrrp or {})))]
    if ra_set:
        sets.append({"name": "ra", "auto-mac-id": RA_ID, "ipv6": {"link-local": RA_LL}})
    irb = irb_vrrp(gw, sets=sets)
    if ra is not None:
        ra = dict(ra)
        if source == "unique":
            ra["source"] = {"unique": [None]}
        elif source:
            ra["source"] = {"anycast": source}
        irb["router-advertisement"] = ra
        # hosts that take the node as a router learn it as one from ND too
        irb["advertise-router-flag"] = "enable"
    edit_ok(
        node,
        "replace",
        ROOT,
        keep_bgp(node, services(vpls(VNI, irb), vpls(200, irb_routed(gw)))),
    )


def configure_all(tgen, **kw):
    for gw in GATEWAYS:
        configure(tgen, gw, **kw)


def check_users(tgen, routers):
    "Every host has exactly routers ({link-local: MAC}) as default routers."
    for h in USERS:
        r = check_routers(tgen.gears[h], "%s-eth0" % h, routers)
        if r:
            return r
    return None


SET_ROUTER = {VLL: VRRP_MAC6}


def check_sender(tgen, sender, dev=VRRP_DEV6, ll=VLL):
    """sender sends the bridge domain's advertisements from dev with ll,
    the other gateway stands by and sent none while sender sent two."""
    node = tgen.gears[sender]
    other = tgen.gears[[gw for gw in GATEWAYS if gw != sender][0]]
    expect(
        check_ra_oper,
        node,
        VNI,
        "sending",
        oper_device=dev,
        oper_source_address=ll,
        count=60,
    )
    expect(check_ra_oper, other, VNI, "standby", oper_device=None)
    before = ra_sent(other, VNI)
    expect(check_ra_sent, node, VNI, ra_sent(node, VNI) + 2, count=60)
    assert ra_sent(other, VNI) == before, "%s sent while %s is the source" % (
        other.name,
        sender,
    )


def check_both_send(tgen, dev_of, ll_of):
    "Both gateways send, gw from dev_of(gw) with ll_of(gw), two more each."
    for gw in GATEWAYS:
        expect(
            check_ra_oper,
            tgen.gears[gw],
            VNI,
            "sending",
            oper_device=dev_of(gw),
            oper_source_address=ll_of(gw),
            count=60,
        )
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        expect(check_ra_sent, node, VNI, ra_sent(node, VNI) + 2, count=60)


def fabric_senders(ras):
    "{outer source (VTEP): count} of advertisements seen on an underlay port."
    out = {}
    for ra in ras:
        out[ra["outer"]] = out.get(ra["outer"], 0) + 1
    return out


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def interface_ra_sent(node, dev):
    "What zebra's interface sender of dev has sent."
    out = node.vtysh_cmd("show interface %s json" % dev, isjson=True)
    return out.get(dev, {}).get("ndRouterAdvertisementsSent", 0)


def test_no_container_no_advertisement():
    """No router-advertisement container: through a VRRP failover by
    priority and back no host receives an advertisement, and zebra's
    interface sender of vr100v6 sent none on either gateway."""
    tgen = _tgen()
    configure_all(tgen)
    expect(check_master, tgen, "gw1", count=60)
    for gw in GATEWAYS:
        expect(check_ra_oper, tgen.gears[gw], VNI, None)
    caps = {h: Capture(tgen.gears[h], "%s-eth0" % h) for h in USERS}
    try:
        configure(tgen, "gw1", priority=50)
        expect(check_master, tgen, "gw2", count=60)
        configure(tgen, "gw1")
        expect(check_master, tgen, "gw1", count=60)
        # time for a sender switched on by the failover to be heard: an
        # interface sender's first advertisements follow within seconds
        capture_adverts(tgen, families=("ipv6",), count=4)
    finally:
        got = {h: c.stop()[0] for h, c in caps.items()}
    for h, ras in got.items():
        assert not ras, "%s received advertisements: %s" % (h, ras)
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        assert interface_ra_sent(node, VRRP_DEV6) == 0, "%s %s sent %d" % (
            gw,
            VRRP_DEV6,
            interface_ra_sent(node, VRRP_DEV6),
        )


def test_vrrp_set_source_only_master_sends():
    """The vrrp set as the bridge domain's only set and source: gw1 sends
    from vr100v6, gw2 stands by. Every advertisement on leaf3's underlay
    port comes from gw1's VTEP, with the set's MAC and link-local, and
    every host has the set's link-local as its one router."""
    tgen = _tgen()
    configure_all(tgen, ra=FAST)
    expect(check_master, tgen, "gw1", count=60)
    cap = Capture(tgen.gears["leaf3"], "leaf3-eth0", underlay=True)
    try:
        check_sender(tgen, "gw1")
    finally:
        ras, _ = cap.stop()
    assert ras, "no advertisement on leaf3's underlay port"
    assert fabric_senders(ras) == {NODE_LO["gw1"]: len(ras)}, fabric_senders(ras)
    assert {(r["smac"], r["src"]) for r in ras} == {(VRRP_MAC6, VLL)}, ras
    expect(check_users, tgen, SET_ROUTER, count=40)


def test_failover_moves_the_sender():
    """gw1 at a priority below gw2's: gw2 sends, gw1 stands by. gw1 back at
    its priority: gw1 sends again. No advertisement on any host's port
    announces a departure, and every host keeps the one router."""
    tgen = _tgen()
    caps = {h: Capture(tgen.gears[h], "%s-eth0" % h) for h in USERS}
    try:
        configure(tgen, "gw1", priority=50, ra=FAST)
        expect(check_master, tgen, "gw2", count=60)
        check_sender(tgen, "gw2")
        expect(check_users, tgen, SET_ROUTER)
        configure(tgen, "gw1", ra=FAST)
        expect(check_master, tgen, "gw1", count=60)
        check_sender(tgen, "gw1")
        expect(check_users, tgen, SET_ROUTER)
    finally:
        got = {h: c.stop()[0] for h, c in caps.items()}
    for h, ras in got.items():
        assert ras, "%s saw no advertisement" % h
        bad = [r for r in ras if is_final(r) or r["lifetime"] == 0]
        assert not bad, "%s: departures %s" % (h, bad)
        assert {(r["smac"], r["src"]) for r in ras} == {(VRRP_MAC6, VLL)}, (h, ras)


def test_ipv4_version2_failover_moves_no_advertisement():
    """The source set with vrrp/ipv4/version 2: IPv4 advertisements of
    version 2, IPv6 of version 3. gw1's IPv4 macvlan removed: gw2 is IPv4
    master, gw1 stays IPv6 master and the advertisements stay with gw1.
    The macvlan made again, gw1 is master of both and still the sender."""
    tgen = _tgen()
    v2 = {"ipv4": {"version": "2"}}
    configure_all(tgen, ra=FAST, vrrp=v2)
    expect(check_master, tgen, "gw1", count=60)
    adverts = capture_adverts(tgen)
    for fam, version in (("ipv4", 2), ("ipv6", 3)):
        got = {a["version"] for v in senders(adverts, fam).values() for a in v}
        assert got == {version}, "%s advertisement versions %s" % (fam, got)
    check_sender(tgen, "gw1")
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    caps = {h: Capture(tgen.gears[h], "%s-eth0" % h) for h in USERS}
    try:
        gw1.cmd_raises("ip link del %s" % VRRP_DEV4)
        try:
            expect(check_role, gw2, "master", ("ipv4",))
            expect(check_role, gw1, "master", ("ipv6",))
            expect(check_role, gw2, "backup", ("ipv6",))
            check_sender(tgen, "gw1")
            assert check_users(tgen, SET_ROUTER) is None, check_users(tgen, SET_ROUTER)
        finally:
            add_macvlan(gw1, VRRP_DEV4, SVI, VRRP_MAC4, mode=VRRP_MODE)
            addr(gw1, VRRP_DEV4, vip(VNI) + "/32")
        expect(check_master, tgen, "gw1", count=60)
        check_sender(tgen, "gw1")
    finally:
        got = {h: c.stop()[0] for h, c in caps.items()}
    for h, ras in got.items():
        assert ras, "%s saw no advertisement" % h
        bad = [r for r in ras if is_final(r) or r["lifetime"] == 0]
        assert not bad, "%s: departures %s" % (h, bad)
        assert {(r["smac"], r["src"]) for r in ras} == {(VRRP_MAC6, VLL)}, (h, ras)
    configure_all(tgen, ra=FAST)


# the routes of the all-active set ra, from both gateways
RA_SET_ROUTES = {gw: {VNI: [RA_MAC]} for gw in GATEWAYS}

OTHER_SOURCES = {
    "unique": (
        lambda gw: SVI,
        lambda gw: eui64_ll(unique_mac(gw, VNI)),
        lambda: {eui64_ll(unique_mac(gw, VNI)): unique_mac(gw, VNI) for gw in GATEWAYS},
    ),
    "ra": (lambda gw: RA_DEV, lambda gw: RA_LL, lambda: {RA_LL: RA_MAC}),
}


@pytest.mark.parametrize("source", sorted(OTHER_SOURCES))
def test_other_source_failover_moves_nothing(source):
    """source (the unique set, or the all-active set ra) is the source:
    both gateways send from its device. A VRRP failover by priority and
    back leaves both sending and every host with the same routers."""
    tgen = _tgen()
    dev_of, ll_of, routers = OTHER_SOURCES[source]
    configure_all(tgen, ra=FAST, source=source, ra_set=True)
    expect(check_master, tgen, "gw1", extra=RA_SET_ROUTES, count=60)
    check_both_send(tgen, dev_of, ll_of)
    expect(check_users, tgen, routers(), count=40)
    caps = {h: Capture(tgen.gears[h], "%s-eth0" % h) for h in USERS}
    try:
        configure(tgen, "gw1", priority=50, ra=FAST, source=source, ra_set=True)
        expect(check_master, tgen, "gw2", extra=RA_SET_ROUTES, count=60)
        check_both_send(tgen, dev_of, ll_of)
        assert check_users(tgen, routers()) is None, check_users(tgen, routers())
        configure(tgen, "gw1", ra=FAST, source=source, ra_set=True)
        expect(check_master, tgen, "gw1", extra=RA_SET_ROUTES, count=60)
        check_both_send(tgen, dev_of, ll_of)
        assert check_users(tgen, routers()) is None, check_users(tgen, routers())
    finally:
        got = {h: c.stop()[0] for h, c in caps.items()}
    want = {(routers()[ll], ll) for ll in routers()}
    for h, ras in got.items():
        ours = [r for r in ras if (r["smac"], r["src"]) in want]
        assert {(r["smac"], r["src"]) for r in ours} == want, (h, ras)
        bad = [r for r in ours if is_final(r) or r["lifetime"] == 0]
        assert not bad, "%s: departures %s" % (h, bad)
        # the source before this one may still be saying goodbye
        others = [r for r in ras if (r["smac"], r["src"]) not in want]
        assert all(is_final(r) for r in others), "%s: other routers %s" % (h, others)
    configure_all(tgen, ra=FAST)
    expect(check_master, tgen, "gw1", count=60)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
