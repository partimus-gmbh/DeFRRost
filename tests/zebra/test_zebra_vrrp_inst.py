# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraVrrpInst(frrtest.TestMultiOut):
    program = "./test_zebra_vrrp_inst"


# the cases of test_zebra_vrrp_inst.c, in the order it runs them
CASES = [
    "tenant A to B on the same devices: B's binding is new",
    "a late master report of A's binding is not taken",
    "A's generation under B's key is not taken",
    "B's report of B's binding is taken",
    "A's report before the pass that moves the set to B counts for A only",
    "after the pass B has no state from A",
    "the same tenant and devices keep the generation and the state",
    "the same tenant on other devices: a new generation, the old report is not taken",
    "the device's MAC changes in place: a new generation, the old report is not taken",
    "the IPv4 device's MAC changes in place: a new generation, the old report is not taken",
    "the group-id changes under the same MACs: a new generation",
    "tenant A to none: A's binding is withdrawn",
    "none to A: a new binding",
    "deleted and created again in two passes: a new generation",
    "deleted and created again in one commit: the same bridge domain",
    "a stale binding takes no report",
    "a stale binding is bound anew",
    "a set that is not bound is told",
    "and told once",
    "it goes without a word: vrrpd has no binding of it",
    "a set that loses its binding is told",
    "and goes without another word",
    "a set that goes bound is unbound first",
    "a commit before its pass: a report counts only for the binding it was of",
    "every start, commit, report and arrival keeps the invariants",
]

for case in CASES:
    TestZebraVrrpInst.okfail(case)
