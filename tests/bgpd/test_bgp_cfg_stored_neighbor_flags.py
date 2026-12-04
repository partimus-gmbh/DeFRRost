# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_neighbor_flags.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredNeighborFlags(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


for case in [
    "neighbor flags, flag set refused by bgpd.c",
    "neighbor flags, rpki strict refused by bgpd.c",
    "neighbor flags, ip-transparent refused by bgpd.c",
    "neighbor flags, bfd strict refused by bgpd.c",
    "neighbor flags, shutdown message stored, then the flag refused",
    "neighbor flags, shutdown without a message refused",
    "neighbor flags, shutdown rtt stored, then the flag refused",
]:
    TestBgpCfgStoredNeighborFlags.okfail(case)
