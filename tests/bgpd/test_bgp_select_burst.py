# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpSelectBurst(frrtest.TestMultiOut):
    program = "./test_bgp_select_burst"


# The cases in the order the program prints them.
for case in [
    "one message is one round, and nothing waits",
    "a burst that has arrived is one round",
    "a burst that arrived during an announcement is one round",
    "a burst for two instances is one round of each",
    "zebra does not stop: the round comes with the end of the time",
    "a neighbor has its turns while the selection waits",
    "a queue that is held is one round when it is let go",
    "bgpd ends: nothing waits",
    "nobody reads what zebra says: nothing waits",
    "no connection to zebra: nothing waits",
]:
    TestBgpSelectBurst.okfail("select burst, %s" % case)
