# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhHold(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_hold"


# the checks of the program, in the order it runs them
CASES = [
    "by hand",
    "by hand, a port that one node serves",
    "what is of an earlier zebra",
    "what is told of a link that was there before",
    "what bgpd hears",
    "every event in every state",
    "fault: a stop holds a port that no other node serves",
    "fault: a stop leaves a port that another node serves",
    "fault: a port is taken back when the other node goes",
    "fault: a node that comes behind the request is not seen",
    "fault: a node that comes behind the wait is seen",
    "fault: a port stays held when no stop comes",
    "fault: zebra that ends alone holds the ports",
    "fault: the script goes on while the host sends here",
    "fault: a hold that was refused counts as done",
    "fault: the script waits for a host that is gone",
    "fault: the others forget the port while the host sends here",
    "fault: the others send to a port that is held",
    "fault: a port that is given up stays announced",
    "fault: another node opens its port beside one that is open",
    "fault: the script goes on while a port is open",
    "fault: a port counts as closed as its segment gets another mode",
    "fault: a port is given up, and its host is not told",
    "fault: a port that one node serves is kept, as its host is not told",
    "fault: the script goes on beside a port that is not read yet",
    "fault: a link without LACP goes down, and nobody asked",
    "fault: a link with LACP goes down, and nobody asked",
    "fault: a port is held that is never to be",
    "fault: admin-down does not take the link down",
    "fault: nothing tells a host without LACP at a port-active port",
    "fault: a link comes up before it is out of sync",
    "fault: a link is in sync before it is down",
    "fault: a slow host hears of the hold 30 s later",
    "fault: a restart waits for a dead neighbor as a boot",
    "fault: a boot does not wait for a late neighbor",
    "fault: a port that served frees one that was held",
    "fault: a link that was held down is released at once",
    "fault: a link that is out of sync is released at once",
    "fault: a port that serves has no mark",
    "fault: a port that never served has the mark",
    "fault: a verdict before all is read",
    "fault: a verdict before the rows are read",
    "fault: a new port is announced before the verdict",
    "fault: a port that goes on is withdrawn until the verdict",
    "fault: the word of bgpd ends no wait",
    "fault: a word that is taken back begins a wait",
    "fault: a wait without a word never ends",
    "fault: each question begins the time anew",
    "fault: nobody comes back at the limit",
    "fault: a port that comes later begins the wait anew",
    "fault: a new setting holds a port that serves",
    "fault: what this zebra has written is of an earlier one",
    "fault: the mark of this zebra lets another segment serve",
    "fault: a node without an uplink keeps its hosts",
    "fault: the ports open with the uplinks",
    "fault: the time runs while no uplink is there",
    "fault: an uplink that is none any more begins a wait",
    "fault: a link that was there before is not told",
    "fault: a restart tells of a link as a boot does",
    "fault: a link that comes in the hold is told of",
    "fault: a port without a link is told of",
    "fault: a link that was there before moves the hold",
]

for case in CASES:
    TestZebraEvpnMhHold.okfail(case)

TestZebraEvpnMhHold.exit_cleanly()
