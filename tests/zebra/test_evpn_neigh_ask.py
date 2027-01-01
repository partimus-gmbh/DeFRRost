# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNeighAsk(frrtest.TestMultiOut):
    program = "./test_evpn_neigh_ask"


def with_a_clock(mac):
    for what in (
        "a host that is gone is withdrawn",
        "and in time if somebody sends to it",
        "fault is found: a question leaves a row that waits",
        "not promised: the kernel asks with each packet at once",
        "not promised: each question waits for longer than the kernel does",
    ):
        TestEvpnNeighAsk.okfail("with a clock, %s: %s" % (mac, what))


def starts(mac):
    for nodes in (1, 2):
        for what in (
            "a host that answers is announced, one that is gone is asked once",
            "fault is found: a host that was found is not asked",
            "fault is found: the host of a row with a mark is not asked",
            "fault is found: without an answer it is found anew",
        ):
            TestEvpnNeighAsk.okfail(
                "%d of the nodes start, %s: %s" % (nodes, mac, what)
            )


with_a_clock("one gateway MAC")
starts("one gateway MAC")
TestEvpnNeighAsk.okfail(
    "one gateway MAC, daemons: a host that is there stays announced"
)
TestEvpnNeighAsk.okfail("one gateway MAC, daemons: one node asks and hears the answer")
TestEvpnNeighAsk.okfail("one gateway MAC, daemons: a host that is gone is withdrawn")
TestEvpnNeighAsk.okfail("one gateway MAC, ports: a host that is there stays announced")
TestEvpnNeighAsk.okfail("one gateway MAC, ports: one node asks and hears the answer")
TestEvpnNeighAsk.okfail("one gateway MAC, ports: a host that is gone is withdrawn")
TestEvpnNeighAsk.okfail("one gateway MAC: all blows at random")
TestEvpnNeighAsk.okfail("one gateway MAC: any order at random")
TestEvpnNeighAsk.okfail("one gateway MAC: fault is found: nobody asks")
TestEvpnNeighAsk.okfail(
    "one gateway MAC: fault is found: a missing answer ends the word"
)
TestEvpnNeighAsk.okfail("one gateway MAC: fault is found: the hold time ends the word")
TestEvpnNeighAsk.okfail(
    "one gateway MAC: fault is found: a failed row is a deleted one"
)
TestEvpnNeighAsk.okfail("one gateway MAC: fault is found: a port that is down hears")
TestEvpnNeighAsk.okfail(
    "one gateway MAC: fault is found: a peer that says less is no reason"
)
TestEvpnNeighAsk.okfail(
    "one gateway MAC: fault is found: the short time beside a lost node"
)
TestEvpnNeighAsk.okfail(
    "one gateway MAC: fault is found: the long time beside a node that is there"
)
TestEvpnNeighAsk.okfail(
    "one gateway MAC: fault is found: a node that goes changes no time"
)
TestEvpnNeighAsk.okfail(
    "one gateway MAC: fault is found: a node that comes changes no time"
)
TestEvpnNeighAsk.okfail(
    "one gateway MAC: fault is found: a node that comes gets no time"
)
TestEvpnNeighAsk.okfail(
    "one gateway MAC: fault is found: a longer time leaves the last question"
)
TestEvpnNeighAsk.okfail(
    "one gateway MAC: fault is found: a shorter time counts for new words alone"
)
TestEvpnNeighAsk.okfail(
    "one gateway MAC, its bond turns to a node whose routes are kept: the host is withdrawn"
)
TestEvpnNeighAsk.okfail(
    "three nodes, one gateway MAC, daemons: a host that is there stays announced"
)
TestEvpnNeighAsk.okfail(
    "three nodes, one gateway MAC, ports: a host that is there stays announced"
)
TestEvpnNeighAsk.okfail("three nodes, one gateway MAC: all blows at random")
TestEvpnNeighAsk.okfail("three nodes, one gateway MAC: any order at random")
with_a_clock("a gateway MAC for each node")
starts("a gateway MAC for each node")
TestEvpnNeighAsk.okfail(
    "a gateway MAC for each node, daemons: a host that is there stays announced"
)
TestEvpnNeighAsk.okfail(
    "a gateway MAC for each node, daemons: one node asks and hears the answer"
)
TestEvpnNeighAsk.okfail(
    "a gateway MAC for each node, daemons: a host that is gone is withdrawn"
)
TestEvpnNeighAsk.okfail(
    "a gateway MAC for each node, ports: a host that is there stays announced"
)
TestEvpnNeighAsk.okfail(
    "a gateway MAC for each node, ports: one node asks and hears the answer"
)
TestEvpnNeighAsk.okfail(
    "a gateway MAC for each node, ports: a host that is gone is withdrawn"
)
TestEvpnNeighAsk.okfail("a gateway MAC for each node: all blows at random")
TestEvpnNeighAsk.okfail("a gateway MAC for each node: any order at random")
TestEvpnNeighAsk.okfail("a gateway MAC for each node: fault is found: a proxy asks too")
TestEvpnNeighAsk.okfail(
    "three nodes, a gateway MAC for each node, daemons: a host that is there stays announced"
)
TestEvpnNeighAsk.okfail(
    "three nodes, a gateway MAC for each node, ports: a host that is there stays announced"
)
TestEvpnNeighAsk.okfail("three nodes, a gateway MAC for each node: all blows at random")
TestEvpnNeighAsk.okfail("three nodes, a gateway MAC for each node: any order at random")
