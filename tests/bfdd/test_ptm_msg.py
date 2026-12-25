# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPtmMsg(frrtest.TestMultiOut):
    program = "./test_ptm_msg"


VALUES = ["detect-multiplier", "receive-interval", "transmit-interval"]
CELLS = {
    "without": ["unset", "set to the default", "set to another value"],
    "with": [
        "unset",
        "unset carrying another value",
        "set to the default",
        "set to another value",
    ],
}

for flags in ("without", "with"):
    for value in VALUES:
        for cell in CELLS[flags]:
            TestPtmMsg.okfail("%s %s, %s flags" % (value, cell, flags))
for name in [
    "every part of a message without flags is refused",
    "every part of an IPv6 multi hop message without names is refused",
    "every part of a message with flags is refused up to the profile name",
    "a trailer of another version is read without flags",
    "a trailer with a flag it does not define is read without flags",
    "a trailer with a byte after it is read without flags",
    "the version byte alone is read without flags",
    "an interface name of 15 bytes is read",
    "an interface name of 16 bytes is refused",
    "a profile name of 63 bytes is read",
    "no profile name is no profile",
    "a local address of the other family is refused",
    "a peer address of no known family is refused",
    "a local address of no known family is refused",
    "a set value outside bfdd's ranges is refused",
    "a message without flags is refused only for a value no session runs",
    "an unset value outside bfdd's ranges is read as unset",
    "hops: 0 leave the minimum TTL unset, 2 set it to 254",
    "lib's message without flags reads back",
    "lib's message with flags reads back",
    "a profile name of 64 bytes is refused",
    "a profile name of 255 bytes is refused",
]:
    TestPtmMsg.okfail(name)
