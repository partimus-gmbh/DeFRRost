# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_af_filters.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredAfFilters(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


for case in [
    "af filters, distribute-list beside a prefix-list",
    "af filters, prefix-list beside a distribute-list",
    "af filters, distribute-list of a bad direction",
    "af filters, distribute-list removal of a bad direction",
    "af filters, prefix-list of a bad direction",
    "af filters, prefix-list removal of a bad direction",
    "af filters, filter-list of a bad direction",
    "af filters, filter-list removal of a bad direction",
    "af filters, route-map of a bad direction",
    "af filters, route-map removal of a bad direction",
    "af filters, allowas-in 0 without origin",
    "af filters, allowas-in 11 with a route-map",
]:
    TestBgpCfgStoredAfFilters.okfail(case)
