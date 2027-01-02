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
    "a deny of a later entry",
    "a deny of a called map",
]

TestBgpWorkingCopy.okfail("every set clause of bgpd has a sample")
for original in ORIGINALS:
    TestBgpWorkingCopy.okfail(
        "the parts that a copy of an attribute %s names" % original
    )
    for end in ENDS:
        TestBgpWorkingCopy.okfail(
            "every set over an attribute %s, %s" % (original, end)
        )
