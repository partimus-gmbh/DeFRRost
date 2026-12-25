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

LISTS = [
    "all next hops that fit are encoded",
    "one next hop more is refused",
]
WITH_MORE = [
    "a message of the greatest length is encoded",
    "one octet more is refused",
    "the next message is encoded",
]
OPAQUE = [
    "the longest data is sent whole",
    "data with one octet more is refused",
    "data longer than any message is refused",
]

TestZclientRefusedEncode.okfail(
    "route: more segments than a next hop can have are refused"
)
for name, rows in (
    ("route", LISTS + WITH_MORE),
    ("route in a buffer that grows", LISTS + WITH_MORE),
    ("labels", LISTS),
    ("labels in a buffer that grows", LISTS),
    ("nexthop group", LISTS),
    ("opaque", OPAQUE),
    ("opaque unicast", OPAQUE),
):
    for row in rows:
        TestZclientRefusedEncode.okfail(name + ": " + row)
