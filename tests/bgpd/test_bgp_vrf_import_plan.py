# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVrfImportPlan(frrtest.TestMultiOut):
    program = "./test_bgp_vrf_import_plan"


# three operations, three states of the path, a hold or none, in scope or
# not, three answers and nineteen lists of imports
TestBgpVrfImportPlan.onesimple("vrf import plan: 2052 inputs")
# every sequence of events from each starting state
for sequences in [
    "53986244 sequences of 7 events from the empty state, 26960 states",
    "15167718 sequences of 6 events from a hold, a live import and a drained target, 10895 states",
    "10681376 sequences of 6 events from two live imports of one path, 13000 states",
    "10681376 sequences of 6 events from a removed import in front of a live one, 12735 states",
    "6076226 sequences of 6 events from a removed path without an OUT, 7798 states",
    "14015727 sequences of 6 events from an ended target, 10055 states",
]:
    TestBgpVrfImportPlan.onesimple("vrf import plan: " + sequences)
# each planted fault, found by the check named for it
for fault in [
    "an OUT in a hold treated as an update",
    "an OUT that respects the one target",
    "a removed import restored before a live one",
    "a release that visits the noted path only",
    "a removal by the route targets of now",
    "a target outside the scope treated as inactive",
    "an import of a path kept as history",
    "no pass at the reap",
]:
    TestBgpVrfImportPlan.onesimple("vrf import plan: fault found: " + fault)
TestBgpVrfImportPlan.onesimple("vrf import plan: all: OK")
