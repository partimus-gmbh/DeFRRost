#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Malformed EVPN routes with `bgp evpn malformed-route-handling` unset: the default,
withdraw-single-nlri.

The malformed route is not used, the other routes of its UPDATE are
processed and the session stays (irb_receive_malformed_common.py has the
cases and the checks). RFC 7606 section 1 on why the session is worth
keeping: "a session reset impacts not only routes with the offending
attribute but also other valid routes exchanged over the session."

With this default a MAC/IP route with MAC Address Length 0 is not handled
as RFC 9135 9.1.1 words it ("MUST use the treat-as-withdraw approach
[RFC7606]"): the other routes of the UPDATE stay. withdraw-update gives
the literal behaviour (test_irb_receive_malformed_withdraw.py).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import get_topogen

from irb_edge_common import ROOT, check_vteps, edit_ok, expect, std_services
from irb_receive_common import (
    INJ_IP,
    _tgen,
    check_injected,
    inject,
    reload_injector,
    setup_module,  # pylint: disable=unused-import
    teardown_module,  # pylint: disable=unused-import
)
from irb_receive_malformed_common import (
    CASES,
    case,
    CASE_IDS,
    CONTROL,
    MAC_A,
    MAC_C,
    POSITIONS,
    TRIPLE_BAD,
    UNREACH_CASES,
    UNREACH_IDS,
    accepted,
    bgpd_log,
    check_counted,
    check_more_updates,
    check_routes_kept,
    check_triple,
    malformed_count,
    plain,
    run_reach,
    run_triple_control,
    run_unreach,
    send_triple,
    session,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

VALUE = None


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP and take the standard sets."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))


def test_twins_accepted():
    """The control of every case: the well-formed twin of each malformed
    route, sent the same way, is accepted."""
    tgen = _tgen()
    leaf2 = get_topogen().gears["leaf2"]
    twins = []
    for case in CASES:
        if case.twin not in twins:
            twins.append(case.twin)
    inject(tgen, [plain(CONTROL), plain(MAC_A)] + twins)
    expect(check_injected, leaf2, 2 + len(twins))


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_reach(case):
    "run_reach(): the route is discarded, the session and the routes stay."
    run_reach(_tgen(), VALUE, case)


@pytest.mark.parametrize("case", UNREACH_CASES, ids=UNREACH_IDS)
def test_unreach(case):
    "run_unreach(): the withdrawal is skipped, the session and the routes stay."
    run_unreach(_tgen(), VALUE, case)


@pytest.mark.parametrize("position", POSITIONS)
def test_three_routes_control(position):
    "run_triple_control()"
    run_triple_control(_tgen(), position)


@pytest.mark.parametrize("position", POSITIONS)
@pytest.mark.parametrize("name,octets", TRIPLE_BAD, ids=[c[0] for c in TRIPLE_BAD])
def test_three_routes(name, octets, position):
    """The malformed NLRI comes first, in the middle and last in an UPDATE
    with two well-formed routes: leaf2 takes both of them, MAC_A with the
    sequence number of that UPDATE, counts the malformed route and keeps
    the session."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    counted = malformed_count(leaf2)
    before = send_triple(tgen, octets, position)
    expect(check_triple, leaf2, before, (MAC_A, MAC_C))
    expect(check_counted, leaf2, VALUE, before, counted)


def test_logged_and_rate_limited():
    """Every malformed route is counted, and bgpd logs an error line with
    the neighbor and what was wrong, at most one a minute for a neighbor:
    the injector repeats the route until a line of its own shows, then
    three more times, which adds no line."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    text = "malformed EVPN type-2 route"
    bad = case("type-2 MAC length 40")
    assert bad.name == "type-2 MAC length 40"
    base = [plain(CONTROL), plain(MAC_A)]
    before = accepted(tgen)
    counted = malformed_count(leaf2)
    lines = len(bgpd_log(leaf2, text))
    sent = [0]

    def resend():
        sent[0] += 1
        mark = session(leaf2)
        reload_injector(tgen, base + [dict(bad.bad, seq=sent[0])])
        expect(check_more_updates, leaf2, mark)

    def logged_after_resend():
        resend()
        new = bgpd_log(leaf2, text)[lines:]
        if any(INJ_IP in line and "MAC address length 40" in line for line in new):
            return None
        return "leaf2: no line for the injector's route after %d of them" % sent[0]

    expect(logged_after_resend, count=80, wait=1)
    logged = len(bgpd_log(leaf2, text))
    for _ in range(3):
        resend()
    expect(check_counted, leaf2, VALUE, before, counted)
    expect(check_routes_kept, leaf2, before, 2)
    assert len(bgpd_log(leaf2, text)) == logged
