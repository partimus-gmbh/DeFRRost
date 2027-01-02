# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpConditionalAdv(frrtest.TestMultiOut):
    program = "./test_bgp_conditional_adv"


TestBgpConditionalAdv.okfail("labeled unicast: a path meets the condition")
TestBgpConditionalAdv.okfail(
    "labeled unicast: the prefix is sent from the RIB of labeled unicast alone"
)
TestBgpConditionalAdv.okfail("VPN: a path under an RD meets the condition")
TestBgpConditionalAdv.okfail("VPN: the advertise-map's path under an RD is sent")
TestBgpConditionalAdv.okfail("VPN: no path under an RD meets the condition")
TestBgpConditionalAdv.okfail("VPN: a path under an RD fails the non-exist condition")
TestBgpConditionalAdv.okfail(
    "another route-map: no family's conditional configuration is changed"
)
TestBgpConditionalAdv.okfail("the condition map edited: labeled unicast withdraws")
TestBgpConditionalAdv.okfail("the condition map edited: the VPN family advertises")
