# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpSelectWait(frrtest.TestMultiOut):
    program = "./test_bgp_select_wait"


# The rows in the order the program prints them.
for row in [
    "nothing unread: it begins at once",
    "a message of zebra's unread: it waits",
    "the last one is read: it begins",
    "it has begun and new ones come: it goes on",
    "zebra never stops: it begins with the end of the time",
    "packets of many neighbors: every tenth call goes on",
    "and again while it runs",
    "both unread, many calls: the time of zebra ends it",
    "both unread, many calls: and nothing else after it",
    "both unread, few calls: the count of the neighbors ends it",
    "two queues: each has a time of its own",
    "every state: no wait with nothing unread",
    "every state: a wait for zebra before it begins, in the time",
    "every state: no wait beyond the longer of both limits",
    "every state: no wait for zebra once it has begun",
    "every state: a wait for the neighbors, nine times in a row",
]:
    TestBgpSelectWait.okfail("select wait, %s" % row)
