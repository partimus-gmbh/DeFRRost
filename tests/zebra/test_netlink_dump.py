# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNetlinkDump(frrtest.TestMultiOut):
    program = "./test_netlink_dump"


TestNetlinkDump.exit_cleanly()
