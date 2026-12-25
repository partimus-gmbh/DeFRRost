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
