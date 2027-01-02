# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_af_flags.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredAfFlags(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


for case in [
    "af flags, stand-ins answer as told",
    "af flags, paths-limit set, the flag refused",
    "af flags, paths-limit removed, the flag refused",
    "af flags, paths-limit set",
]:
    TestBgpCfgStoredAfFlags.okfail(case)
