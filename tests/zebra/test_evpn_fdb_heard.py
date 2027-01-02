# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnFdbHeard(frrtest.TestMultiOut):
    program = "./test_evpn_fdb_heard"


# the checks of the program, in the order it runs them
CASES = [
    "bridge: what was sent last, for each wish",
    "bridge: a row on this port, on another one, static and without a mark",
    "costs: a wish leads to one operation more of each row at most",
    "costs: a row of another program leads to two of each at most",
    "fault: a ring ends a pause",
    "fault: a ring of a due object leaves the row zebra's",
    "fault: an answer behind a ring makes the row zebra's",
    "fault: a ring forgets the answer",
    "fault: another port counts as the same",
    "fault: the message has no path of its own",
    "fault: a delete of an own row is dropped",
    "fault: an echo rings",
    "fault: a leftover rings in the start",
    "fault: one half rings alone",
    "fault: a row without a mark rings",
    "all: a start with rows of an earlier zebra",
    "all: a start in which another program writes",
    "all: another program writes the device's row",
    "all: another program writes the bridge's row",
    "all: writes that are refused and answers that are lost",
]

for case in CASES:
    TestEvpnFdbHeard.okfail(case)
