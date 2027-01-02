# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisCfgHold(frrtest.TestMultiOut):
    program = "./test_isis_cfg_hold"


TestIsisCfgHold.okfail("every cell of the table")
TestIsisCfgHold.okfail("every sequence of events from the start")
TestIsisCfgHold.okfail("the runs of a start, a load, a failure and a loss")
