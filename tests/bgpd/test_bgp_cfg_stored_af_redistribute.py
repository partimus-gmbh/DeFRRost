# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_af_redistribute.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredAfRedistribute(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


for case in [
    "af redistribute, maximum-paths set refused behind bgp_maximum_paths_set()",
    "af redistribute, maximum-paths unset refused behind bgp_maximum_paths_unset()",
    "af redistribute, redistribute stored, then the registration found in place",
    "af redistribute, redistribute unchanged, the registration found in place",
    "af redistribute, redistribute keeping both, the registration found in place",
    "af redistribute, redistribute stored and registered",
    "af redistribute, redistribute unchanged, no registration",
]:
    TestBgpCfgStoredAfRedistribute.okfail(case)
