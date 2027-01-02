# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraZservTurn(frrtest.TestMultiOut):
    program = "./test_zebra_zserv_turn"


# the cases of test_zebra_zserv_turn.c, in the order it runs them
CASES = [
    "no message left ends the turn",
    "a message that queues nothing waits for no room and no other client",
    "the bound ends the turn for either kind",
    "a message that queues something waits for room",
    "a message that queues something waits for the clients before it",
    "the first in line goes on while there is room",
    "every turn over every order of messages",
]

for case in CASES:
    TestZebraZservTurn.okfail(case)
