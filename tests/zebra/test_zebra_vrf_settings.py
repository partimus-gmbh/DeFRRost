# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraVrfSettings(frrtest.TestMultiOut):
    program = "./test_zebra_vrf_settings"


CASES = [
    "sequences: every sequence of up to five events keeps the rules",
    "action: a setting of a VRF zebra has is applied at its commit",
    "action: a setting of a VRF zebra does not have waits",
    "action: a waiting setting is applied when its VRF appears",
    "action: a setting goes with its VRF",
    "action: a setting comes back with its VRF",
    "action: a changed value replaces the old one",
    "action: an unset setting is taken back",
    "action: the settings of an l3vpn that goes are taken back",
    "action: a setting moves with its l3vpn",
    "action: a setting the classic side takes in the same commit is not taken back",
    "action: a setting taken from the classic side is applied",
    "action: a move leaves the classic value of the old VRF",
    "action: an l3vpn without settings plans nothing",
    "action: a classic setting alone plans nothing",
]

for case in CASES:
    TestZebraVrfSettings.okfail(case)
