#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Every leaf of irb/router-advertisement on the wire.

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
    VLL,
    expect,
)
from irb_ra_common import (
    check_routers,
)
from irb_router_advertisement_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    FULL,
    FULL_WIRE,
    H1DEV,
    ROUTER,
    _tgen,
    apply,
    captured_content,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_every_leaf_on_the_wire():
    """Every leaf of the model set to another value than its default shows
    in the advertisements of both leaves, which stay identical: the
    numbers, the flags, an MTU option, prefixes with their flags and
    lifetimes (a list entry replaces the automatic prefix), routes with
    preference and lifetime, DNS servers and search domains."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    for name in LEAVES:
        apply(tgen.gears[name], dict(FULL))
    seen = captured_content(tgen)
    for name in LEAVES:
        # the routes come in the order of the configuration's list
        seen[name]["routes"].sort()
        assert seen[name] == FULL_WIRE, (name, seen[name])

    # h1 takes the routes: the route information options are well-formed
    def h1_route():
        out = h1.cmd_raises("ip -6 route show 2001:db8:f00::/48 dev %s" % H1DEV)
        return None if "via %s" % VLL in out and "pref low" in out else out

    expect(h1_route)
    expect(check_routers, h1, H1DEV, ROUTER)

    # The DNS lists go out in the order the user gave them, also after an
    # entry moved or a new one came in front of the others.
    servers, domains = FULL["dns"]["server"], FULL["dns"]["search-domain"]
    for servers, domains in (
        (servers[::-1], domains[::-1]),
        (["2001:db8::55"] + servers[::-1], ["first.example.net"] + domains[::-1]),
    ):
        ra = dict(FULL)
        ra["dns"] = {"server": servers, "search-domain": domains, "lifetime": 600}
        for name in LEAVES:
            apply(tgen.gears[name], ra)
        seen = captured_content(tgen)
        for name in LEAVES:
            assert seen[name]["rdnss"] == [(600, s) for s in servers], seen[name]
            assert seen[name]["dnssl"] == [(600, d) for d in domains], seen[name]
