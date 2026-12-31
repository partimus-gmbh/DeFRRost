# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpWorkingCopy(frrtest.TestMultiOut):
    program = "./test_bgp_working_copy"


ORIGINALS = [
    "with parts of its own",
    "that names interned parts",
    "that is interned",
]

ENDS = [
    "an accept",
    "a reject of a later entry",
    "a reject of the next policy",
    "a reject of a policy that is asked",
]

TestBgpWorkingCopy.okfail("every action of bgpd has a sample")
for original in ORIGINALS:
    TestBgpWorkingCopy.okfail(
        "the parts that a copy of an attribute %s names" % original
    )
    for end in ENDS:
        TestBgpWorkingCopy.okfail(
            "every action over an attribute %s, %s" % (original, end)
        )
