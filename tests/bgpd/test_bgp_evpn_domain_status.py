# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The rows of test_bgp_evpn_domain_status.c, in the order the program prints them.
class TestBgpEvpnDomainStatus(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_domain_status"


for row in range(16):
    TestBgpEvpnDomainStatus.okfail(
        "row disabled %d running %d on there %d vrf active %d"
        % ((row >> 3) & 1, (row >> 2) & 1, (row >> 1) & 1, row & 1)
    )
TestBgpEvpnDomainStatus.okfail("the reasons have distinct names")
