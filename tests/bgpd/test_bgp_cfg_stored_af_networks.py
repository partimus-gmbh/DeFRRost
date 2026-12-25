# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_af_networks.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredAfNetworks(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


for case in [
    "aggregate replaced, the new one refused",
    "aggregate made, refused",
    "aggregate replaced, the new one made",
    "aggregate given again with its values",
]:
    TestBgpCfgStoredAfNetworks.okfail(case)
