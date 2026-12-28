#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"The flood entries of leaf1, with one VXLAN device for the VNIs 100 and 200."

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
# the tests run in this order
from fdb_rows_cases import (  # noqa: E402, F401
    tgen,
    leaves,
    device,
    test_the_configuration_loads,
)
from fdb_rows_flood import (  # noqa: E402, F401
    test_a_refused_entry,
    test_the_vni_gets_another_device,
    test_flood_entries_over_a_start,
    test_a_leaf_that_left_meanwhile,
    test_vnis_that_ended_meanwhile,
    test_evpn_that_ended_meanwhile,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

MODE = "svd"
