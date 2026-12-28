# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnLease(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_lease"


# the checks of test_zebra_evpn_lease.c, in the order it runs them
CASES = [
    "a word counts by the last look alone, and never behind the end",
    "the loop is told when that changes",
    "a break forgets the words, nothing else does",
    "the next look is behind half a second, or at the deadline",
    "each state was gone through",
    "no VLAN is open at a port that the file does not name",
    "a port may open with a segment and with the file, and only so",
    "zebra does not end with an open port",
    "zebra ends once its ports are seen closed",
    "a port leaves the file once it is closed, and the file goes with the last",
    "without a single-active segment nothing is written",
    "one write is enough",
    "zebra goes on with its end only when each port was seen closed",
    "a port that the file alone names is shut when zebra ends, not before",
    "a file that cannot be read stays as it is, and no VLAN opens",
    "the drops of a closed port come first, then the accepts go",
    "another zebra reads the ports of the file",
    "and puts its own process into it",
    "a process is named with the time it began alone, or not at all",
    "a file that is not whole, or has a line that names no port, is not read",
    "a port whose name tc does not read as one word is never open",
]

for case in CASES:
    TestZebraEvpnLease.okfail(case)
