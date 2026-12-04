# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_af_filters.c adds to the program, in the order
# the program prints them. None yet.
class TestBgpCfgStoredAfFilters(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"
