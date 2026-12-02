# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZclientRefusedEncode(frrtest.TestMultiOut):
    program = "./test_zclient_refused_encode"


# The lines are matched in the order the program prints them.
TestZclientRefusedEncode.okfail("route types: 18 to 22 are reserved")
for encoder in (
    "route",
    "labels",
    "opaque notification",
    "opaque unicast",
    "nexthop group",
):
    if encoder != "nexthop group":
        TestZclientRefusedEncode.okfail(encoder + ": named route type is encoded")
    TestZclientRefusedEncode.okfail(encoder + ": reserved route type is refused")
    TestZclientRefusedEncode.okfail(
        encoder + ": reserved route type leaves the buffer as it was"
    )
