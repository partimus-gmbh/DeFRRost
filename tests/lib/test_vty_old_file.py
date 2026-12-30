# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVtyOldFile(frrtest.TestMultiOut):
    program = "./test_vty_old_file"


for line in ("no line of an old file is run and what runs stays",):
    TestVtyOldFile.okfail(line)
TestVtyOldFile.exit_cleanly()
