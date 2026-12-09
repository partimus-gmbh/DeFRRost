#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Source anycast and link-local: the configured link-local, one of
several sets, external VRRP.

Topology, fixtures and helpers: irb_router_advertisement_source_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAVES,
    ROOT,
    VLL,
    VMAC6,
    addr,
    edit_refused,
    expect,
    host_mac,
    services,
    unique_ll,
    unique_mac,
    vip6,
    vpls,
    keep_bgp,
)
from irb_ra_common import (
    Capture,
    check_ra_oper,
    check_routers,
    ra_oper,
    ra_sent,
    solicit,
)
from irb_router_advertisement_source_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    FAST,
    H1DEV,
    LASTING,
    VLLB,
    VMAC6B,
    _tgen,
    apply,
    irb100,
    irb200,
    kernel_ll,
    ping6,
    wait_sent,
    with_source,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_configured_link_local_is_the_source():
    """A link-local configured on the unique set is the source, although
    vlan100 also has the kernel's: every advertisement names its source
    address. Without the address on the device the node sends nothing."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    want = {unique_ll(n, 100): unique_mac(n, 100) for n in LEAVES}
    for name in LEAVES:
        leaf = tgen.gears[name]
        apply(
            leaf,
            with_source(FAST, "unique"),
            unique_link_local=unique_ll(name, 100),
        )
        expect(
            check_ra_oper,
            leaf,
            100,
            "no-source-address",
            "%s is not on vlan100" % unique_ll(name, 100),
        )
        addr(leaf, "vlan100", unique_ll(name, 100) + "/64")
        expect(
            check_ra_oper,
            leaf,
            100,
            "sending",
            oper_device="vlan100",
            oper_source_address=unique_ll(name, 100),
        )
    expect(check_routers, h1, H1DEV, want, count=40)
    cap = Capture(h1, H1DEV)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 2)
    ras, _ = cap.stop()
    assert {r["src"] for r in ras} == set(want), ras
    for name in LEAVES:
        addr(tgen.gears[name], "vlan100", unique_ll(name, 100) + "/64", add=False)


def test_source_names_one_of_several_anycast_sets():
    """With two anycast sets the configuration must name the source. The
    advertisements come from that set's device, MAC and link-local, and
    move with the choice."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    edit_refused(
        leaf1,
        "replace",
        ROOT,
        keep_bgp(
            leaf1,
            services(
                vpls(100, irb100("leaf1", dict(FAST), second_set=True)),
                vpls(200, irb200(None)),
            ),
        ),
        "needs a source",
        ROOT,
    )
    for source, dev, ll, mac in (
        ("gw2", "gw100b", VLLB, VMAC6B),
        ("gw", "gw100v6", VLL, VMAC6),
    ):
        for name in LEAVES:
            apply(tgen.gears[name], with_source(FAST, source), second_set=True)
        for name in LEAVES:
            expect(
                check_ra_oper,
                tgen.gears[name],
                100,
                "sending",
                oper_device=dev,
                oper_source_address=ll,
                oper_source_mac=mac,
            )
        # the routers of before run out: nothing of an anycast set says goodbye
        expect(check_routers, h1, H1DEV, {ll: mac}, count=60)


def test_external_vrrp_only_the_active_node_sends():
    """With redundancy-mode external-vrrp the node whose device has the
    set's addresses sends, the other one reads standby. When the addresses
    move the advertisements move with them, nobody announces a departure
    and h1 keeps its one router."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST), external=True)
    expect(check_routers, h1, H1DEV, {VLL: VMAC6}, count=60)
    cap = Capture(h1, H1DEV)

    def hold(leaf, has):
        "Give the leaf's device the set's IPv6 addresses, or take them."
        for a in (VLL + "/64", vip6(100) + "/128"):
            addr(leaf, "gw100v6", a, add=has)

    def only(active, standby):
        expect(check_ra_oper, active, 100, "sending", oper_device="gw100v6")
        expect(
            check_ra_oper,
            standby,
            100,
            "standby",
            "gw100v6 has none of the set's IPv6 addresses",
            oper_device=None,
        )
        sent = ra_sent(standby, 100)
        wait_sent(active, 2)
        assert ra_sent(standby, 100) == sent
        expect(check_routers, h1, H1DEV, {VLL: VMAC6})

    hold(leaf2, False)
    only(leaf1, leaf2)
    hold(leaf1, False)
    hold(leaf2, True)
    only(leaf2, leaf1)
    ras, _ = cap.stop()
    assert ras and not [r for r in ras if r["lifetime"] == 0], ras

    # both active again, as all-active nodes
    hold(leaf1, True)
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
        expect(check_ra_oper, tgen.gears[name], 100, "sending", oper_device="gw100v6")


def test_external_vrrp_standby_keeps_its_link_local():
    """The usual external-vrrp layout: the set's link-local is auto, every
    device keeps its own, and only the global address moves. The node
    with the address sends and answers solicitations, the other one reads
    standby and does neither. With the address on neither node nobody
    sends. Nobody announces a departure, h1 keeps the router."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    vip_addr = vip6(100) + "/128"
    for name in LEAVES:
        apply(tgen.gears[name], dict(LASTING), external=True, ll=None)
    for name in LEAVES:
        expect(
            check_ra_oper,
            tgen.gears[name],
            100,
            "sending",
            oper_device="gw100v6",
            oper_source_address=VLL,
        )
    expect(check_routers, h1, H1DEV, {VLL: VMAC6}, count=60)
    cap = Capture(h1, H1DEV)

    def solicited(answering):
        """h1 asks. The leaves in answering hear it and send one
        advertisement more. Returns what every leaf had sent before."""
        before = {n: ra_oper(tgen.gears[n], 100) for n in LEAVES}

        def answered():
            for n in answering:
                now = ra_oper(tgen.gears[n], 100)
                if now["solicits-received"] <= before[n]["solicits-received"]:
                    return "%s has not heard the solicitation" % n
                if now["sent"] <= before[n]["sent"]:
                    return "%s has not answered" % n
            return None

        solicit(h1, H1DEV, host_mac(h1))
        expect(answered)
        # a round trip to both leaves later the others had their chance too
        for n in LEAVES:
            expect(ping6, h1, "%s%%%s" % (kernel_ll(n), H1DEV))
        return before

    def silent(leaf, before):
        assert ra_sent(leaf, 100) == before[leaf.name]["sent"], leaf.name

    def standby(leaf):
        expect(
            check_ra_oper,
            leaf,
            100,
            "standby",
            "gw100v6 has none of the set's IPv6 addresses",
            oper_device=None,
        )

    # leaf1 has the address, leaf2 only its link-local
    addr(leaf2, "gw100v6", vip_addr, add=False)
    standby(leaf2)
    before = solicited(["leaf1"])
    wait_sent(leaf1, 2)
    silent(leaf2, before)

    # the address moves to leaf2
    addr(leaf1, "gw100v6", vip_addr, add=False)
    addr(leaf2, "gw100v6", vip_addr)
    standby(leaf1)
    expect(check_ra_oper, leaf2, 100, "sending", oper_source_address=VLL)
    before = solicited(["leaf2"])
    wait_sent(leaf2, 2)
    silent(leaf1, before)

    # neither has it
    addr(leaf2, "gw100v6", vip_addr, add=False)
    standby(leaf2)
    before = solicited([])
    for name in LEAVES:
        silent(tgen.gears[name], before)

    ras, _ = cap.stop()
    assert ras and not [r for r in ras if r["lifetime"] == 0], ras
    expect(check_routers, h1, H1DEV, {VLL: VMAC6})

    for name in LEAVES:
        addr(tgen.gears[name], "gw100v6", vip_addr)
        apply(tgen.gears[name], dict(FAST))
        expect(check_ra_oper, tgen.gears[name], 100, "sending", oper_device="gw100v6")
