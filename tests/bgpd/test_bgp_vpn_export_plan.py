# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVpnExportPlan(frrtest.TestMultiOut):
    program = "./test_bgp_vpn_export_plan"


# every input of six keys with six shapes of copies each, twelve outcomes
TestBgpVpnExportPlan.onesimple("vpn export plan: 559872 inputs")
# every sequence of six of the thirteen events, each followed by a pass
TestBgpVpnExportPlan.onesimple("vpn export plan: 4826809 sequences of 6 events")
TestBgpVpnExportPlan.onesimple("vpn export plan: all: OK")
