# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVrfImportPlan(frrtest.TestMultiOut):
    program = "./test_bgp_vrf_import_plan"


# four operations, three states of the path, a hold or none, in scope or
# not, three answers and nineteen lists of imports
TestBgpVrfImportPlan.onesimple("vrf import plan: 2736 inputs")
# a running pass: each request and the end of a run, from every state
TestBgpVrfImportPlan.onesimple(
    "vrf import plan: 1011 steps from 123 states of a running pass"
)
# passes within passes: the first inner requests chosen freely, then rules for ever
for cases in [
    "3477876 cases of 4 inner requests, 2 passes deep, 8 writes at most",
    "87739392 cases that ask for ever, 2 passes deep, 44 writes at most",
]:
    TestBgpVrfImportPlan.onesimple("vrf import plan: " + cases)
for fault in [
    "an inner request run at once",
    "an inner request dropped",
    "the first of two inner requests kept",
    "a pass of an OUT turned into an UPDATE",
    "a pass that may ask for ever",
    "a drain that no request of the path finds",
    "a target asked while it drains",
]:
    TestBgpVrfImportPlan.onesimple("vrf import plan: fault found: " + fault)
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
