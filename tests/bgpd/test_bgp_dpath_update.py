# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpDpathUpdate(frrtest.TestMultiOut):
    program = "./test_bgp_dpath_update"


for case in [
    "an EVPN route with one domain",
    "an IPv4 VPN route with one domain",
    "an IPv6 VPN route with one domain",
    "two segments stay two",
    "a type that nobody knows",
    "the Partial bit stays",
    "more than 255 octets",
    "a second one is dropped",
    "beside withdrawals alone",
    "a route of the NLRI field",
    "an IPv6 unicast route",
    "no octets",
    "less than a domain",
    "a segment without a domain",
    "a segment over the end",
    "three octets too many",
    "not transitive",
    "well-known",
    "discarded by the setting of the neighbor",
    "discarded by the setting, beside a unicast route",
    "withdrawn by the setting of the neighbor",
]:
    TestBgpDpathUpdate.okfail("D-PATH in an UPDATE, %s" % case)
