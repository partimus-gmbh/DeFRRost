# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestZclientReadTurn(frrtest.TestMultiOut):
    program = "./test_zclient_read_turn"


# The lines are matched in the order the program prints them.
for line in (
    "all that waits is taken in one turn",
    "a turn that has used its time ends behind the message",
    "a handler stops the client",
    "a handler resets the client",
    "a handler connects the client again",
    "a handler frees the client",
    "a write of a handler fails",
    "a handler stops another client",
    "a message that came in part waits for its rest alone",
    "a message longer than the buffer is taken",
    "a length that can not be ends the session",
    "what zebra sent before it closed is taken",
):
    TestZclientReadTurn.okfail(line)
