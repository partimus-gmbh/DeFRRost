#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The anycast set on the SVI with its kernel link-local, and the SVI
deleted and back.

Topology, fixtures and helpers: irb_router_advertisement_source_common.py.
"""

import os
import signal
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAVES,
    addr,
    any_mac,
    eui64_ll,
    expect,
    local_fdb,
    vip,
    vip6,
)
from irb_ra_common import (
    Capture,
    check_ra_oper,
    check_routers,
    check_slaac,
    content,
    ra_sent,
    withdrawn,
)
from irb_router_advertisement_source_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    FAST,
    H2DEV,
    PREFIX200,
    _tgen,
    apply,
    svi200,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_anycast_on_the_svi_with_its_kernel_link_local():
    """The default layout: the anycast set is on the SVI and its
    link-local is auto, the one the kernel derives from the shared MAC.
    Both leaves send from vlan200 with that address, h2 has one router and
    an address from the listed prefix. There is no unique address, so the
    list is all the advertisements carry."""
    tgen = _tgen()
    h2 = tgen.gears["h2"]
    ll, mac = eui64_ll(any_mac(200)), any_mac(200)
    ra = dict(FAST, prefix=[{"prefix": PREFIX200}])
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST), ra)
    for name in LEAVES:
        expect(
            check_ra_oper,
            tgen.gears[name],
            200,
            "sending",
            oper_device="vlan200",
            oper_source_address=ll,
            oper_source_mac=mac,
        )
    expect(check_routers, h2, H2DEV, {ll: mac}, count=40)
    expect(check_slaac, h2, H2DEV, PREFIX200)
    cap = Capture(h2, H2DEV)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 2, vni=200)
    ras, _ = cap.stop()
    assert ras, ras
    for r in ras:
        got = content(r)
        assert (got["src"], got["smac"], got["slla"]) == (ll, mac, mac), got
        assert got["prefixes"] == [(PREFIX200, 1, 1, 2592000, 604800)], got


def test_svi_deleted_and_back():
    """The SVI that sends is deleted: the bridge domain has no SVI, the
    node reads not-bound. A new SVI is bound and sends again. What the
    node still owed the hosts of the old SVI, a prefix taken out while it
    was down, is forgotten when the SVI is deleted, not before, and the
    new SVI starts without it, also one that gets the old one's interface
    index at once."""
    tgen = _tgen()
    h2, leaf1, leaf2 = (tgen.gears[n] for n in ("h2", "leaf1", "leaf2"))
    listed = dict(FAST, prefix=[{"prefix": PREFIX200}])

    # what leaf1 owes the hosts of the SVI goes with the SVI
    leaf1.cmd_raises("ip link set vlan200 down")
    expect(check_ra_oper, leaf1, 200, "not-bound", oper_device=None)
    apply(leaf1, dict(FAST), dict(FAST))
    # the prefix as on-link and as a source of addresses
    expect(check_ra_oper, leaf1, 200, "not-bound", pending_withdrawals=2)
    leaf1.cmd_raises("ip link del vlan200")
    expect(
        check_ra_oper, leaf1, 200, "not-bound", oper_device=None, pending_withdrawals=0
    )
    sent = ra_sent(leaf1, 200)
    wait_sent(leaf2, 2, vni=200)
    assert ra_sent(leaf1, 200) == sent

    cap = Capture(h2, H2DEV)
    svi200(leaf1, kernel_link_local=False)
    expect(
        check_ra_oper,
        leaf1,
        200,
        "sending",
        oper_device="vlan200",
        oper_source_address=eui64_ll(any_mac(200)),
        pending_withdrawals=0,
    )
    wait_sent(leaf1, 3, vni=200)
    ras, _ = cap.stop()
    # leaf2 still has the prefix: nothing of what h2 hears withdraws anything
    assert ras and not [r for r in ras if withdrawn(r)], ras
    apply(leaf1, dict(FAST), listed)
    expect(check_ra_oper, leaf1, 200, "sending", pending_withdrawals=0, count=40)
    wait_sent(leaf1, 1, vni=200)

    # The same with a new SVI that has the old one's index before zebra
    # looks at the router advertisements again.
    index = leaf1.cmd_raises("cat /sys/class/net/vlan200/ifindex").strip()
    leaf1.cmd_raises("ip link set vlan200 down")
    expect(check_ra_oper, leaf1, 200, "not-bound", oper_device=None)
    apply(leaf1, dict(FAST), dict(FAST))
    expect(check_ra_oper, leaf1, 200, "not-bound", pending_withdrawals=2)
    cap = Capture(h2, H2DEV)
    # zebra stands still meanwhile and reads both kernel messages together
    zebra = leaf1.claim_locked_pidfile("/var/run/frr/zebra.pid")
    assert zebra is not None, "zebra does not run on leaf1"
    try:
        assert zebra.signal(signal.SIGSTOP), "zebra on leaf1 exited"
        try:
            leaf1.cmd_raises(
                "printf 'link del vlan200\\n"
                "link add link bridge name vlan200 index %s type vlan id 200\\n'"
                " | ip -batch -" % index
            )
        finally:
            zebra.signal(signal.SIGCONT)
    finally:
        zebra.close()
    assert leaf1.cmd_raises("cat /sys/class/net/vlan200/ifindex").strip() == index
    leaf1.cmd_raises("ip link set vlan200 address %s addrgenmode none" % any_mac(200))
    leaf1.cmd_raises("ip link set vlan200 master t10")
    leaf1.cmd_raises("sysctl -w net.ipv4.conf.vlan200.arp_ignore=1")
    leaf1.cmd_raises("ip link set vlan200 up")
    addr(leaf1, "vlan200", eui64_ll(any_mac(200)) + "/64")
    addr(leaf1, "vlan200", vip(200) + "/24")
    addr(leaf1, "vlan200", vip6(200) + "/64")
    local_fdb(leaf1, any_mac(200), 200)
    expect(
        check_ra_oper,
        leaf1,
        200,
        "sending",
        oper_device="vlan200",
        pending_withdrawals=0,
        count=60,
    )
    wait_sent(leaf1, 3, vni=200)
    ras, _ = cap.stop()
    assert ras and not [r for r in ras if withdrawn(r)], ras
    apply(leaf1, dict(FAST), listed)
