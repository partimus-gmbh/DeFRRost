# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_af_activation.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredAfActivation(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


for case in [
    "af activation, activate, a group's member in the other family",
    "af activation, activate, link-state not registered",
    "af activation, activate, a group in the other family",
    "af activation, activate, a group without members",
    "af activation, activate, a neighbor in the other family",
    "af activation, deactivate, no family structure",
]:
    TestBgpCfgStoredAfActivation.okfail(case)
