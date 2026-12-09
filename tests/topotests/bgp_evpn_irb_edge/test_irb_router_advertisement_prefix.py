#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A prefix flag switched off, and an entry kept through commits.

Topology, fixtures and helpers: irb_router_advertisement_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAVES,
    expect,
)
from irb_ra_common import (
    Capture,
    check_no_repeats,
    check_onlink,
    check_paced,
    check_ra_oper,
    check_routers,
    default_routers,
    slaac_addresses,
    withdrawn,
)
from irb_router_advertisement_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    FAST,
    H1DEV,
    ROUTER,
    _tgen,
    apply,
    by_leaf,
    nothing_owed,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_a_prefix_flag_switched_off_is_withdrawn():
    """h1 has a prefix as on-link and has formed an address in it. With
    only on-link switched off h1 drops the on-link route and keeps the
    address as it is. With only autonomous switched off the address is
    deprecated at once and valid for two hours at most, and the on-link
    route stays. A cleared flag alone would change neither at a host."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    prefix = "2001:db8:5::/64"

    def push(**flags):
        ra = dict(FAST)
        ra["prefix"] = [dict({"prefix": prefix}, **flags)]
        for name in LEAVES:
            apply(tgen.gears[name], ra)

    def address(preferred):
        "h1's address in the prefix is preferred, or deprecated and short-lived."
        addrs = slaac_addresses(h1, H1DEV, prefix)
        if len(addrs) != 1:
            return "h1 addresses in %s: %s" % (prefix, addrs)
        _, pref, valid = addrs[0]
        if preferred and (pref < 600000 or valid < 2500000):
            return "h1 address not as advertised: %s" % (addrs,)
        if not preferred and (pref != 0 or not 0 < valid <= 7200):
            return "h1 address not deprecated for two hours at most: %s" % (addrs,)
        return None

    push()
    expect(check_onlink, h1, H1DEV, prefix)
    expect(address, True)

    push(**{"on-link": "disable"})
    expect(check_onlink, h1, H1DEV, prefix, present=False)
    expect(address, True)
    push()
    expect(check_onlink, h1, H1DEV, prefix)
    expect(address, True)

    push(autonomous="disable")
    expect(address, False)
    expect(check_onlink, h1, H1DEV, prefix)
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))


def test_an_entry_kept_through_commits_is_one_entry():
    """The default route and a DNS server stay through four commits that
    change something else, and every leaf advertises after each. Then both
    are retired: each leaf owes exactly two withdrawals, and each of its
    next three advertisements names the server once."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    server = "2001:db8::55"
    keep = dict(FAST, dns={"server": [server]})
    keep["router-lifetime"] = 9000
    for hop in range(30, 34):
        for name in LEAVES:
            apply(tgen.gears[name], dict(keep, **{"current-hop-limit": hop}))
        for name in LEAVES:
            wait_sent(tgen.gears[name], 1)
    nothing_owed(tgen)

    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    retired = dict(FAST)
    retired["router-lifetime"] = 0
    for name in LEAVES:
        apply(tgen.gears[name], retired)
        expect(check_ra_oper, tgen.gears[name], 100, "sending", pending_withdrawals=2)
    nothing_owed(tgen)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 1)
    ras, _ = cap.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None
    for name in LEAVES:
        told = [withdrawn(r) for r in by_leaf(ras, name) if withdrawn(r)]
        assert told == [{"rdnss": [server]}] * 3, (name, ras)
    assert default_routers(h1, H1DEV) == []
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
    expect(check_routers, h1, H1DEV, ROUTER, count=40)
