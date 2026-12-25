# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraPd(frrtest.TestMultiOut):
    program = "./test_zebra_pd"


TestZebraPd.exit_cleanly()
