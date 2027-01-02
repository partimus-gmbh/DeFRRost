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
    "action: a setting moves with its l3vpn and takes its new value",
    "action: two l3vpns that exchange their VRFs exchange their settings",
    "action: a setting handed to another l3vpn of the VRF with its value",
    "action: a renamed VRF loses the settings of its earlier name",
    "action: a renamed VRF takes the settings of its new name",
    "action: a renamed VRF keeps a setting its new name wants the same",
    "action: a renamed VRF its l3vpn follows keeps its settings",
    "action: a rename and a commit in one turn",
    "action: a VRF renamed back takes its settings again",
    "action: an l3vpn without settings plans nothing",
    "many: the settings of all VRFs, set, kept and changed",
    "many: within 2 s of CPU",
]

for case in CASES:
    TestZebraVrfSettings.okfail(case)
