#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"Rows nobody names over a start of leaf1's zebra, with one VXLAN device for the VNIs 100 and 200."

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
from fdb_rows_start import (  # noqa: E402, F401
    test_wanted_rows_over_a_start,
    test_a_row_of_another_program,
    test_rows_of_hosts_that_left_meanwhile,
    test_the_bridges_half_of_a_leftover,
    test_a_row_of_another_program_in_a_graceful_start,
    test_a_router_mac_whose_tenant_comes_late,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

MODE = "svd"
