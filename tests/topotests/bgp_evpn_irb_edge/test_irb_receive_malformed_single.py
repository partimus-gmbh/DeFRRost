#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Malformed EVPN routes with `bgp evpn malformed-route-handling withdraw-single-nlri`,
the default written out: the same outcomes as with the setting unset
(test_irb_receive_malformed_default.py).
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
    handling,
    run_reach,
    run_unreach,
    set_handling,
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

VALUE = "withdraw-single-nlri"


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
    "run_reach(): the route is not used, the session and the routes stay."
    run_reach(_tgen(), VALUE, case)


@pytest.mark.parametrize("case", UNREACH_CASES, ids=UNREACH_IDS)
def test_unreach(case):
    "run_unreach(): the route is not used, the session and the routes stay."
    run_unreach(_tgen(), VALUE, case)
