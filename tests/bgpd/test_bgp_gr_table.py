# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpGrTable(frrtest.TestMultiOut):
    program = "./test_bgp_gr_table"


# the cases of test_bgp_gr_table.c, in the order it runs them: the functions,
# the routers it searches, the faults it has to find
CASES = [
    "when a wait opens",
    "when an own wait has ended",
    "when a word is due",
    "the steps of a word",
    "a tenant, its imports and its type 5 route",
    "a tenant without neighbors",
    "a leaked route becomes a type 5 route, made when received",
    "the same, made when the next hop is answered",
    "the same, made when selected",
    "a leak alone, three disturbances",
    "two instances import from each other",
    "an instance without graceful restart imports",
    "imports by route target, and a labeled type 5 route",
    "a labeled type 5 route alone",
    "graceful restart switched on in the wait",
    "a multihop neighbor that stays away",
    "the EVPN role moves",
    "the EVPN role moves, and the family with it",
    "the same, and zebra goes away",
    "the daemon restarts",
    "the daemon restarts, an instance that feeds nobody is late",
    "routes held back from zebra",
    "a leak, and updates behind the installation",
    "COMPLETE past the queue to zebra",
    "a queued route moves behind COMPLETE",
    "an own wait ends without its mark",
    "a word without a mark of its own",
    "no table feeds another",
    "labeled type 5 routes feed nobody",
    "a route target that no list names",
    "tenants do not feed the EVPN table",
    "an own wait asked in place of the word",
    "a mark stays when a wait opens",
    "a mark stays without a connection",
    "a mark stays behind its instance",
    "a given word is owed again",
    "PENDING behind the routes",
    "PENDING without a record",
    "a load opens a tier that ended",
    "the second tier opens again",
    "the EVPN wait ends a wait to come",
    "the word asked in place of the own wait",
    "nobody looks after a neighbors' word",
    "nobody looks after an own end",
    "nobody looks after the startup window",
    "nobody looks after a commit",
    "nobody looks after a deletion",
    "nobody looks after the connect",
    "nobody looks after the hold",
    "the neighbors asked before the restart ends",
    "the starter asks another question",
    "the starter sees held updates",
    "a table that ended for nobody gets the role",
    "a word stays in front of what a commit queued",
    "End-of-RIB does not ask for the installation",
    "End-of-RIB waits for an installation without a time",
    "nobody looks after the last answer",
]

for case in CASES:
    TestBgpGrTable.okfail(case)
