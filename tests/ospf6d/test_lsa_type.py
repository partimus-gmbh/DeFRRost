# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestLsaType(frrtest.TestMultiOut):
    program = "./test_lsa_type"


TestLsaType.okfail("inter prefix, /128 is received")
TestLsaType.okfail("inter prefix, /128 is read")
TestLsaType.okfail("inter prefix, /33 is read")
TestLsaType.okfail("inter prefix, /129 is refused")
TestLsaType.okfail("inter prefix, /128 without its octets is refused")

bits = ["the U bit", "AS scope", "link scope"]
for name in bits:
    TestLsaType.okfail("inter prefix with %s, any body is received" % name)
    TestLsaType.okfail("inter prefix with %s, is an unknown type" % name)
for name in bits:
    TestLsaType.okfail("inter prefix with %s, no prefix is read" % name)

TestLsaType.okfail("inter prefix, no body is refused")
TestLsaType.okfail("inter prefix with the U bit, no body is received")
TestLsaType.okfail("function code 0x103, no body is received")
TestLsaType.okfail("inter prefix, is listed")
TestLsaType.okfail("function code 0x103, is listed")
TestLsaType.okfail("group membership, is listed")
