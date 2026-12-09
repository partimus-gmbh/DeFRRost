#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Malformed EVPN routes with `bgp evpn malformed-route-handling withdraw-update`.

RFC 7606 section 2, treat-as-withdraw: "the UPDATE message containing the
path attribute in question MUST be treated as though all contained routes
had been withdrawn just as if they had been listed in the WITHDRAWN ROUTES
field (or in the MP_UNREACH_NLRI attribute if appropriate)". The session
stays.

This is the value that handles a MAC/IP route with MAC Address Length 0
as RFC 9135 9.1.1 words it: "If the receiving NVE receives [...] an EVPN
RT-2 with a MAC address length of zero, then it MUST use the
treat-as-withdraw approach [RFC7606] and SHOULD log an error message."
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import ROOT, check_vteps, edit_ok, expect, std_services
from irb_receive_common import (
    _tgen,
    setup_module,  # pylint: disable=unused-import
    teardown_module,  # pylint: disable=unused-import
)
from irb_receive_malformed_common import (
    CASE_IDS,
    CASES,
    check_counted,
    check_triple,
    CONTROL,
    handling,
    malformed_count,
    POSITIONS,
    run_reach,
    run_triple_control,
    run_unreach,
    send_triple,
    set_handling,
    TRIPLE_BAD,
    UNREACH_CASES,
    UNREACH_IDS,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

VALUE = "withdraw-update"


def test_evpn_convergence():
    """Both leaves see each other as remote VTEP and take the standard
    sets, leaf2 has the setting."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, VALUE)
    assert handling(leaf2) == VALUE


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_reach(case):
    "run_reach(): the session and the routes of other UPDATEs stay."
    run_reach(_tgen(), VALUE, case)


@pytest.mark.parametrize("case", UNREACH_CASES, ids=UNREACH_IDS)
def test_unreach(case):
    "run_unreach(): the session and the routes of other UPDATEs stay."
    run_unreach(_tgen(), VALUE, case)


@pytest.mark.parametrize("position", POSITIONS)
def test_three_routes_control(position):
    "run_triple_control()"
    run_triple_control(_tgen(), position)


@pytest.mark.parametrize("position", POSITIONS)
@pytest.mark.parametrize("name,octets", TRIPLE_BAD, ids=[c[0] for c in TRIPLE_BAD])
def test_three_routes(name, octets, position):
    """The malformed NLRI comes first, in the middle and last in an UPDATE
    with two well-formed routes: leaf2 withdraws both of them, MAC_A that
    it held before and took again ahead of the malformed NLRI included,
    keeps the route of another UPDATE (CONTROL) and the session, and
    counts the malformed route."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    assert CONTROL
    counted = malformed_count(leaf2)
    before = send_triple(tgen, octets, position)
    expect(check_triple, leaf2, before, ())
    expect(check_counted, leaf2, VALUE, before, counted)
