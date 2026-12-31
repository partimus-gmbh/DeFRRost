# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhTrace(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_trace"


for case in [
    "side by side",
    "every order",
    "port: the hold hears of an old row, whatever the other links have",
    "fault: a write is not told",
    "fault: a write counts with its answer alone",
    "fault: the record of another device is the one before",
    "fault: a look that shows nothing is not told",
]:
    TestZebraEvpnMhTrace.okfail(case)

TestZebraEvpnMhTrace.exit_cleanly()
