# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_neighbor_graceful.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredNeighborGraceful(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


for case in [
    "neighbor graceful, graceful-restart set, the step answers an error",
    "neighbor graceful, graceful-restart removed, the step answers an error",
    "neighbor graceful, graceful-restart-helper set, the step answers an error",
    "neighbor graceful, graceful-restart-helper removed, the step answers an error",
    "neighbor graceful, graceful-restart-disable set, the step answers an error",
    "neighbor graceful, graceful-restart-disable removed, the step answers an error",
    "neighbor graceful, local-role refused by bgpd.c",
]:
    TestBgpCfgStoredNeighborGraceful.okfail(case)
