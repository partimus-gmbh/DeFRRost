# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnHandover(frrtest.TestMultiOut):
    program = "./test_evpn_handover"


for line in (
    "no attributes",
    "each value of the flags: the lowest bit is the backup's, the next the primary's",
    "behind other communities, with an MTU",
    "what a primary of SR OS sends",
    "what a backup of SR OS sends",
    "the same one twice is one",
    "two with other flags: none of them counts",
    "two with another MTU: none of them counts",
    "one that is cut is no one",
):
    TestEvpnHandover.okfail(line)
