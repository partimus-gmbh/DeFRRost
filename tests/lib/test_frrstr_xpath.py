# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestFrrstrXpath(frrtest.TestMultiOut):
    program = "./test_frrstr_xpath"


TestFrrstrXpath.exit_cleanly()
