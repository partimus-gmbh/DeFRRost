# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnReq(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_req"


# the checks of test_zebra_evpn_req.c, in the order it runs them
CASES = [
    "one class: an id taken was FREE before (Q1)",
    "one class: a result reaches its class only from a LIVE id, once per publication, the id FREE before the call (Q2)",
    "one class: a result for a FREE, FORGOTTEN or unknown id is counted and dropped (Q3)",
    "one class: a refusal leaves the ids as they were and publishes nothing, after a taken id the cursor stays advanced (Q4, Q7)",
    "one class: id 0 is never given (Q5)",
    "one class: after terminate nothing is registered, taken or delivered (Q6)",
    "one class: an id comes back only after N - 1 - H other allocations of its class (Q9)",
    "one class: the shadow and the table agree, and the walk reaches every id held, a forgotten id and results owed after terminate",
    "two classes: an event on one class leaves the other's ids, cursor and counters as they were (Q8)",
    "two classes: both classes hold id 1 LIVE in a reached state",
    "two classes: takings, refusals, results and forgets follow the rules on either class",
    "a 32-bit space: ids start at 1, wrap past 0 and skip the held ones",
]

for case in CASES:
    TestZebraEvpnReq.okfail(case)
