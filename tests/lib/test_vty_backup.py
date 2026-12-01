# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVtyBackup(frrtest.TestRefOut):
    program = "./test_vty_backup"
