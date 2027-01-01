# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVtyshDeliver(frrtest.TestMultiOut):
    program = "./test_vtysh_deliver"


# The checks of test_vtysh_deliver.c, in the order the program prints them.
SEND = [
    "the plan and the outcome as the table says",
    "an excluded daemon gets no write and no connect",
    "inside a load or a configuration nobody is connected or written again",
    "a recipient lost or connected again stops the load and the configuration",
    "a connection that is not a recipient of the running load or configuration gets nothing",
    "outside them a lost connection is made again quietly",
    "a held connection is never made again, a write on it never written again",
    "a command is written again only when nothing of it was written",
    "a command is written again at most once",
    "outside them an answer that broke off fails the command",
    "a closed connection holds no configuration and nothing of a load",
    "configure taken makes a recipient, end leaves, a marker arms, the end marker disarms",
]

LINE = [
    "the verdict as the table says",
    "a line goes on to the next daemon as upstream's executor does",
    "a line a recipient was lost at stops the load and the configuration",
    "an answer that broke off fails the line",
    "-c fails a command none of whose daemons has a connection",
    "a line only excluded daemons take succeeds",
    "vtysh leaves a node none of whose daemons has a connection",
    "an absent daemon is named, it never fails the line on its own",
    "vtysh's own handler runs as upstream's executor says",
    "a configure not taken by all is taken back",
]

STOP = [
    "a connection the load armed is closed when the load ends",
    "a recipient of the configuration gets end",
    "a recipient that does not take the end is closed",
    "a closed or remade connection gets nothing",
    "a connection outside the configuration and the load's state gets nothing",
    "a configure taken back while the load goes on leaves its markers",
    "a stopped command fails, whatever its handler returned",
    "after a stop vtysh is out of the configuration, also after a do",
    "a command without a stop keeps its status and node",
    "a save is whole only when no daemon is left out",
    "a save ends for each daemon asked that did not give its configuration",
    "a line is lost for its daemons when none of them gave a configuration",
]

LOADS = [
    "a daemon lost at configure in a copy leaves no daemon armed",
    "a configure refused up to the bound fails the load and leaves no daemon armed",
    "a daemon lost between the load's start and configure stops it",
    "a daemon not running when the load began is absent",
    "an answer that broke off is not asked again",
    "a command nothing of which was written goes once more",
    "a loss in a do inside a configuration stays a stop",
    "the end of a load disarms and closes nobody",
]

CONTEXT = [
    "after the exits the recipient is in the match node",
    "no exit past CONFIG_NODE",
    "a match not above the node, an exit from CONFIG_NODE or a bad entry refuses",
    "the node after the line follows its node effect",
    "the end exits back to CONFIG_NODE",
    "an entered node's exits follow its parents, not where it was entered",
]

SEQUENCES = [
    "a vni after a vrf and another daemon's node",
    "nested nodes and a line of the parent",
    "an exit in the stream",
    "a match node the recipient never entered",
    "a key chain entered from a key",
    "a key chain entered from a key chain",
]

for check in SEND:
    TestVtyshDeliver.okfail("send, %s: " % check)
for check in LINE:
    TestVtyshDeliver.okfail("line, %s: " % check)
for check in STOP:
    TestVtyshDeliver.okfail("stop, %s: " % check)
for seq in LOADS:
    TestVtyshDeliver.okfail("load %s: " % seq)
for check in CONTEXT:
    TestVtyshDeliver.okfail("node context, %s: " % check)
for seq in SEQUENCES:
    TestVtyshDeliver.okfail("sequence %s: " % seq)
