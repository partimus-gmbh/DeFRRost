# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnLeaseBeat(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_lease_beat"


# the checks of test_zebra_evpn_lease_beat.c, in the order it runs them
CASES = [
    "a VLAN is open only beside a heartbeat that holds, and never with the other node",
    "nor while bgpd and zebra begin",
    "no port closes while a main thread is busy",
    "nor while an older bgpd goes on beside a newer one, and ends",
    "nor one that the lease or the loss of LACP holds closed when the other one ends",
    "from each state the port opens again",
]

# what is broken on purpose, each one is found
PLANTS = [
    "a word is taken under another count",
    "a word of another life of bgpd is taken",
    "an older connection is heard beside a newer one",
    "the end of bgpd's connections says nothing",
    "the end time is not looked at",
    "a heartbeat that waits unread counts as one that holds",
    "an old heartbeat decides beside one that waits",
    "a break leaves the words",
    "a change is said by the next heartbeat alone",
    "a new connection is no break",
    "a lost connection is not made again",
    "the clock stands while the machine sleeps",
    "bgpd takes leave without a last heartbeat",
    "the rest of a message is never written",
    "the lease comes back and opens a port that is given away",
    "a port that was given away keeps its word",
]

for case in CASES + ["it is seen when " + plant for plant in PLANTS]:
    TestZebraEvpnLeaseBeat.okfail(case)
