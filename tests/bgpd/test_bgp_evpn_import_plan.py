# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnImportPlan(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_import_plan"


for rule in [
    "a place in the scope has a live copy exactly if it wants the route",
    "a copy outside of the scope is as before",
    "a copy that is wanted before and after does not end",
    "a place takes one step, however often it is named",
    "a copy ends once",
    "ends and steps come in their order",
]:
    TestBgpEvpnImportPlan.okfail(rule)
