#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The switches of irb/router-advertisement turned off, on the wire.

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
)
from irb_ra_common import (
    INFINITE,
    PRF,
)
from irb_router_advertisement_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    FAST,
    PREFIX6,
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


def test_switches_off_on_the_wire():
    """The switches in their other state: explicit disable equals unset for
    the two flags, auto-prefixes disable leaves only the listed prefix,
    DNS options without a lifetime live 3 times max-interval, and
    router-lifetime 0 with a preference sends medium (RFC 4191)."""
    tgen = _tgen()
    ra = {}
    ra.update(FAST)
    ra.update(
        {
            "managed-configuration": "disable",
            "other-configuration": "disable",
            "auto-prefixes": "disable",
            "router-lifetime": 0,
            "router-preference": "high",
            "prefix": [
                {
                    "prefix": "2001:db8:1::/64",
                    "on-link": "enable",
                    "autonomous": "enable",
                }
            ],
            "dns": {"server": ["2001:db8::53"], "search-domain": ["example.com"]},
        }
    )
    for name in LEAVES:
        apply(tgen.gears[name], ra)
    seen = captured_content(tgen)
    for name in LEAVES:
        got = seen[name]
        assert (got["M"], got["O"]) == (0, 0), got
        assert got["prefixes"] == [("2001:db8:1::/64", 1, 1, 2592000, 604800)], got
        assert got["rdnss"] == [(12, "2001:db8::53")], got
        assert got["dnssl"] == [(12, "example.com")], got
        assert (got["lifetime"], got["prf"]) == (0, PRF["medium"]), got

    # auto-prefixes enable is the same as unset, and a low preference
    ra["auto-prefixes"] = "enable"
    ra["dns"]["lifetime"] = "infinite"
    ra["router-lifetime"] = 100
    ra["router-preference"] = "low"
    for name in LEAVES:
        apply(tgen.gears[name], ra)
    seen = captured_content(tgen)
    for name in LEAVES:
        got = seen[name]
        assert got["prefixes"] == [
            ("2001:db8:1::/64", 1, 1, 2592000, 604800),
            (PREFIX6, 1, 1, 2592000, 604800),
        ], got
        assert got["rdnss"] == [(INFINITE, "2001:db8::53")], got
        assert (got["lifetime"], got["prf"]) == (100, PRF["low"]), got
