# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest

from test_zebra_evpn_mh_rows import CASES


# test_zebra_evpn_mh_rows.c with sets of all VLAN IDs, for a part of the states
class TestZebraEvpnMhRowsWide(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_rows_wide"


for case in CASES:
    TestZebraEvpnMhRowsWide.okfail(case)
