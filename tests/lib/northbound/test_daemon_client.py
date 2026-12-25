# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbDaemonClient(frrtest.TestRefOut):
    program = "./test_daemon_client"
