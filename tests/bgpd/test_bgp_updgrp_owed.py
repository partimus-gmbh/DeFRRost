# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpUpdgrpOwed(frrtest.TestMultiOut):
    program = "./test_bgp_updgrp_owed"


# The cases in the order the program prints them.
for case in [
    "a request makes the debt and starts the timer",
    "force adds to it",
    "and stays behind a request without",
    "the reads stop the timer and leave the debt",
    "a walk that another one asked for leaves it too",
    "the end of the reads starts the timer again",
    "the debt ends where the group is asked",
    "the reads make none",
    "a request during the reads makes one and starts no timer",
    "it ends with the session, the reads go on",
    "and their end starts no timer then",
    "every state with a next hop of each, the first route",
    "every state with a next hop of each, the last route",
    "every state with refreshes, the first route",
    "every state with refreshes, the last route",
    "a timer that says what is owed is seen by a route",
    "a timer that says what is owed is seen by a next hop",
    "a timer that says what is owed is seen by EoRR",
    "force that is lost in a wait is seen",
    "force that a request does not add is seen",
    "a walk for two with the force of one is seen",
    "reads that leave the neighbor held are seen",
    "a walk of another one that answers a held one is seen",
    "a timer that starts during the reads is seen",
]:
    TestBgpUpdgrpOwed.okfail(case)
