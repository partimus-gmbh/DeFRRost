# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVownName(frrtest.TestMultiOut):
    program = "./test_vown_name"


TestVownName.exit_cleanly()
