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
]

CONTEXT = [
    "after the exits the recipient is in the match node",
    "no exit for a node it never entered",
    "a match off the path, an exit from CONFIG_NODE or a bad entry refuses",
    "the path after the line follows its node effect",
    "the end exits back to CONFIG_NODE",
]

SEQUENCES = [
    "a vni after a vrf and another daemon's node",
    "nested nodes and a line of the parent",
    "an exit in the stream",
    "a match node the recipient never entered",
]

for check in DELIVERY:
    TestVtyshDeliver.okfail("delivery, %s: " % check)
for check in CONTEXT:
    TestVtyshDeliver.okfail("node context, %s: " % check)
for seq in SEQUENCES:
    TestVtyshDeliver.okfail("sequence %s: " % seq)
