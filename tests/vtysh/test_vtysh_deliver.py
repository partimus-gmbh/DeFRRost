# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVtyshDeliver(frrtest.TestMultiOut):
    program = "./test_vtysh_deliver"


# The checks of test_vtysh_deliver.c, in the order the program prints them.
DELIVERY = [
    "the delivery as the table says",
    "an excluded recipient gets no line and no marker",
    "a line only excluded recipients take succeeds and runs the local handler",
    "both executors decide alike",
    "the matching mask never changes",
    "each recipient of the mask has one outcome, none outside it",
    "a recipient gone since the start fails the line",
    "the line kind changes nothing",
    "a recipient absent at the start is skipped and named, never failed",
    "a recipient replaced since the start fails the line and gets no write",
    "a line no running recipient can take fails",
    "the line is written to the recipients of the start that are still there only",
]

CONNECTIONS = [
    "the daemon's bits as its connections say",
    "one instance gone fails the daemon while another is there",
    "a connection reconnected since the start is a replaced recipient",
    "a line is written to the connections of the start only",
    "a connection that came up after the start gets nothing",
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

for check in DELIVERY:
    TestVtyshDeliver.okfail("delivery, %s: " % check)
for check in CONNECTIONS:
    TestVtyshDeliver.okfail("connections, %s: " % check)
for check in CONTEXT:
    TestVtyshDeliver.okfail("node context, %s: " % check)
for seq in SEQUENCES:
    TestVtyshDeliver.okfail("sequence %s: " % seq)
