#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Malformed EVPN routes with `bgp evpn malformed-route-handling reset-session`, the
behaviour bgpd inherited.

RFC 7606 section 2, session reset: "a NOTIFICATION is sent and the session
terminated." leaf2 sends Error Code 3 (UPDATE Message Error), and the
routes of the session go with it.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    ROOT,
    check_vteps,
    edit_ok,
    expect,
    std_services,
    zebra_mac,
)
from irb_receive_common import (
    _tgen,
    setup_module,  # pylint: disable=unused-import
    teardown_module,  # pylint: disable=unused-import
)
from irb_receive_malformed_common import (
    accepted,
    CASE_IDS,
    CASES,
    check_family_disabled,
    CONTROL,
    handling,
    MAC_A,
    run_reach,
    run_unreach,
    set_handling,
    UNREACH_CASES,
    UNREACH_IDS,
    VNI,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

VALUE = "reset-session"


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
    "run_reach(): the session is reset with a NOTIFICATION."
    run_reach(_tgen(), VALUE, case)


@pytest.mark.parametrize("case", UNREACH_CASES, ids=UNREACH_IDS)
def test_unreach(case):
    "run_unreach(): the session is reset with a NOTIFICATION."
    run_unreach(_tgen(), VALUE, case)


def test_session_comes_back():
    """After the reset the injector, now without the malformed route, gets
    its session again and leaf2 takes its routes."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    before = accepted(tgen)
    assert before["bgpState"] == "Established"
    assert check_family_disabled(leaf2, False) is None
    for mac in (CONTROL, MAC_A):
        assert zebra_mac(leaf2, VNI, mac)["type"] == "remote"
