# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnEsNoRole(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_es_no_role"


# The cases in the order the program prints them.
for case in [
    "the VXLAN transport disabled before both events, beside a default instance",
    "the VXLAN transport disabled between two events, beside a default instance",
    "the VXLAN transport disabled behind both events, beside a default instance",
    "the VXLAN transport disabled before both events, without a default instance",
    "the VXLAN transport disabled between two events, without a default instance",
    "the VXLAN transport disabled behind both events, without a default instance",
    "the domain gone before both events, beside a default instance",
    "the domain gone between two events, beside a default instance",
    "the domain gone behind both events, beside a default instance",
    "the domain gone before both events, without a default instance",
    "the domain gone between two events, without a default instance",
    "the domain gone behind both events, without a default instance",
    "the domain gone with the BGP of its underlay before both events, beside a default instance",
    "the domain gone with the BGP of its underlay between two events, beside a default instance",
    "the domain gone with the BGP of its underlay behind both events, beside a default instance",
    "the domain gone with the BGP of its underlay before both events, without a default instance",
    "the domain gone with the BGP of its underlay between two events, without a default instance",
    "the domain gone with the BGP of its underlay behind both events, without a default instance",
]:
    TestBgpEvpnEsNoRole.okfail(case)
TestBgpEvpnEsNoRole.exit_cleanly()
