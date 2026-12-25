# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraNhgExchange(frrtest.TestMultiOut):
    program = "./test_zebra_nhg_exchange"


for case in [
    "a member has one reference more than its group",
    "from nothing on",
    "from two groups with a route each on",
    "from a group of the kernel's beside one of the daemon's on",
    "a member comes with the group's own reference alone",
    "a member that goes keeps the references of the routes",
    "a word takes a reference beside the one of the timer",
    "a later exchange takes the mark back",
    "a word marks its group and asks for no walk",
    "the walk of a look forgets what words marked",
    "the answer to a request before the last one counts",
    "nobody hears that a request before the last one was taken",
    "a request that is not queued takes the place of the last one",
    "other members wait for the answer that is on its way",
]:
    TestZebraNhgExchange.okfail(case)
