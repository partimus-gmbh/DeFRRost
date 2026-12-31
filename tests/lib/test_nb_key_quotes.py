# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbKeyQuotes(frrtest.TestMultiOut):
    program = "./test_nb_key_quotes"


TestNbKeyQuotes.okfail("interface eth0: taken")
TestNbKeyQuotes.okfail("interface west\\: taken")
TestNbKeyQuotes.okfail("interface o'neil: refused")
TestNbKeyQuotes.okfail('interface say "hi": refused')
for case in (
    "a value with a single quote is taken",
    "a value with a double quote is taken",
    "a value with both beside the one that is there is refused",
    "a value with both alone is refused",
):
    TestNbKeyQuotes.okfail(case)
