#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Removed configuration forgets what hosts hold, and IPv6 ND rests
while the bridge domain has router advertisement.

Topology, fixtures and helpers: irb_router_advertisement_source_common.py.
"""

import os
import sys

import json

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAVES,
    check_vteps,
    config,
    expect,
)
from irb_ra_common import (
    Capture,
    check_default_routes,
    check_onlink,
    check_ra_oper,
    check_route,
    check_routers,
    is_final,
    withdrawn,
)
from irb_router_advertisement_source_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_unique as setup_module,
    teardown_module,
    H1DEV,
    ROUTE,
    UNIQUE,
    _tgen,
    apply,
    kernel_ll,
    names,
    onlink,
    routers,
    svi_back,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_removed_configuration_forgets_what_hosts_hold():
    """What leaf1 knows of its hosts lives with router-advertisement.
    leaf1's SVI is down when a commit takes an on-link prefix out. Then
    router-advertisement is removed and made again, switched off and with
    the prefix. When the SVI is back leaf1 says nothing, and h1 keeps the
    prefix, the router and the route. Switched on without the prefix,
    leaf1 does not withdraw it: it never sent it in this life. The way the
    guide names takes it from h1: the prefix at lifetime 0, then out."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    prefix = "2001:db8:a600::/64"
    with_prefix = dict(UNIQUE, prefix=[onlink(prefix)])

    apply(leaf1, with_prefix)
    expect(check_onlink, h1, H1DEV, prefix)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "not-bound", pending_withdrawals=1)
    apply(leaf1, None)
    apply(leaf1, dict(with_prefix, **{"admin-state": "disable"}))
    expect(check_ra_oper, leaf1, 100, "disabled", pending_withdrawals=0)

    cap = Capture(h1, H1DEV)
    svi_back(leaf1)
    expect(check_vteps, tgen, count=60)
    wait_sent(leaf2, 2)
    ras, _ = cap.stop()
    assert not [r for r in ras if r["src"] == mine], ras
    assert check_onlink(h1, H1DEV, prefix) is None
    assert check_default_routes(h1, H1DEV, both) is None
    assert check_route(h1, H1DEV, ROUTE, both) is None

    cap = Capture(h1, H1DEV)
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    wait_sent(leaf1, 3)
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == mine]
    assert ras and not [r for r in ras if withdrawn(r) or is_final(r)], ras
    assert not names(ras, prefix), ras
    assert check_onlink(h1, H1DEV, prefix) is None

    gone = {"prefix": prefix, "autonomous": "disable"}
    gone.update({"valid-lifetime": 0, "preferred-lifetime": 0})
    apply(leaf1, dict(UNIQUE, prefix=[gone]))
    expect(check_onlink, h1, H1DEV, prefix, present=False)
    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_ipv6_nd_rests_while_the_bridge_domain_has_router_advertisement():
    """'ipv6 nd' is configured on leaf1's SVI. The bridge domain has one
    router configuration, the IRB's: while that exists the interface
    advertises nothing, also when the IRB's router is switched off. Then
    h1 has no router at leaf1 at all. A commit that takes a prefix out of
    the IRB that is off sends nothing either. Only when
    router-advertisement is removed does the interface advertise, with its
    own lifetime, and it rests again when router-advertisement is back."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    own = "configure terminal\ninterface vlan100 vrf t10\n"
    prefix = "2001:db8:a500::/64"
    with_prefix = dict(UNIQUE, prefix=[onlink(prefix)])
    off = {"admin-state": "disable"}

    def lifetime_of_mine():
        out = json.loads(h1.cmd_raises("ip -6 -j route show default dev %s" % H1DEV))
        return [r.get("expires") for r in out if r.get("gateway") == mine]

    apply(leaf1, with_prefix)
    expect(check_onlink, h1, H1DEV, prefix)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    config(
        leaf1,
        own + "no ipv6 nd suppress-ra\nipv6 nd ra-interval 3\nipv6 nd ra-lifetime 77\n",
    )

    cap = Capture(h1, H1DEV)
    apply(leaf1, dict(with_prefix, **off))
    expect(check_ra_oper, leaf1, 100, "disabled", pending_withdrawals=0)
    expect(check_default_routes, h1, H1DEV, routers("leaf2"), count=10)
    apply(leaf1, dict(UNIQUE, **off))
    expect(check_ra_oper, leaf1, 100, "disabled", pending_withdrawals=1)
    wait_sent(leaf2, 3)
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == mine]
    # the IRB's goodbye is the last word from leaf1
    assert ras and is_final(ras[-1]), ras
    assert not [r for r in ras if is_final(r)][1:], ras
    assert not [r for r in ras if r["lifetime"] == 77], ras
    assert check_default_routes(h1, H1DEV, routers("leaf2")) is None
    assert check_onlink(h1, H1DEV, prefix) is None

    # switched on again the IRB withdraws the prefix, as the router it was
    apply(leaf1, dict(UNIQUE))
    expect(check_onlink, h1, H1DEV, prefix, present=False)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    # without router-advertisement the SVI is the interface's
    apply(leaf1, None)
    expect(
        lambda: None
        if [t for t in lifetime_of_mine() if t and t <= 77]
        else "h1 default route through leaf1: %s" % lifetime_of_mine(),
        count=20,
    )
    cap = Capture(h1, H1DEV)
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100")
    wait_sent(leaf1, 3)
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == mine]
    # the last three are the IRB's: nothing of the interface's after the claim
    assert [r["lifetime"] for r in ras[-3:]] == [9000] * 3, ras
    config(
        leaf1,
        own + "ipv6 nd suppress-ra\nno ipv6 nd ra-lifetime\nno ipv6 nd ra-interval\n",
    )
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)
