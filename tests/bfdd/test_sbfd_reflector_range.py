# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestSbfdReflectorRange(frrtest.TestMultiOut):
    program = "./test_sbfd_reflector_range"


TestSbfdReflectorRange.okfail(
    "add and remove against the classic set, discriminators 1-12"
)
TestSbfdReflectorRange.okfail(
    "add and remove against the classic set, discriminators 4294967284-4294967295"
)
TestSbfdReflectorRange.okfail(
    "a range over another source's entries adds only what they lack"
)
TestSbfdReflectorRange.okfail("a range over entries of its source merges with them")
TestSbfdReflectorRange.okfail("a remove cuts and splits entries up to 4294967295")
TestSbfdReflectorRange.okfail("the overlap check finds every overlap")
