# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestBgpEvpnGateway(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_gateway"


for check in [
    "every row of the facts",
    "every world of a tenant without an L3VNI",
    "left out and found: the setting",
    "left out and found: the import starts or ends",
    "left out and found: a copy comes or goes",
    "left out and found: a host of the bridge domain comes or goes",
    "left out and found: the bridge domain gets or loses its SVI",
    "left out and found: an answer of zebra",
]:
    TestBgpEvpnGateway.okfail(check)
