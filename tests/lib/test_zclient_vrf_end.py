# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZclientVrfEnd(frrtest.TestMultiOut):
    program = "./test_zclient_vrf_end"


# The lines are matched in the order the program prints them.
for line in (
    "the client talked to zebra before the add",
    "the process ends with status 75",
    "nothing is sent to zebra after the add",
    "no exit handler ran",
    "the log has the line once",
    "a log that blocks: status 75 within two seconds",
    "a log that blocks: nothing is sent, no exit handler ran",
    "a log that blocks, SIGALRM off: status 75 within two seconds",
    "a log that blocks, SIGALRM off: nothing is sent, no exit handler ran",
    "no report of a sanitizer",
):
    TestZclientVrfEnd.okfail(line)
