# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraAdmin(frrtest.TestMultiOut):
    program = "./test_zebra_admin"


TestZebraAdmin.exit_cleanly()
