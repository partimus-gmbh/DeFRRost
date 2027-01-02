# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpGrRetention(frrtest.TestMultiOut):
    program = "./test_bgp_gr_retention"


# the cases in the order the program prints them, then the faults it has to find
for case in [
    "an instance retains by itself",
    "a tenant follows the EVPN instance",
    "nothing else retains",
    "the records at zebra in every order of events",
    "a tenant follows against its own mode",
    "a VRF without EVPN follows",
    "the tenant is not asked when the EVPN instance changes",
    "the mode of all instances counts as the tenant's",
    "the mode of a neighbor counts as the tenant's",
    "nobody asks at the connect",
]:
    TestBgpGrRetention.okfail(case)

TestBgpGrRetention.exit_cleanly()
