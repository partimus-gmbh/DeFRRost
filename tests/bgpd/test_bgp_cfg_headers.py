# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpCfgHeaders(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_headers"


for header in [
    "cfg",
    "clear",
    "instance_cfg",
    "vpn_cfg",
    "global_cfg",
    "neighbor_cfg",
    "af_cfg",
    "evpn_cfg",
]:
    TestBgpCfgHeaders.okfail("bgpd/bgp_%s.h alone" % header)
