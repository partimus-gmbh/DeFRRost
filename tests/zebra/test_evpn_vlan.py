# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnVlan(frrtest.TestMultiOut):
    program = "./test_evpn_vlan"


for case in [
    "step: every state, set of claims and age",
    "step: the order of the claims does not matter",
    "step: a second one with nothing changed changes nothing",
    "sequence: the holder is the one that the past gives",
]:
    TestEvpnVlan.okfail(case)

TestEvpnVlan.onesimple("end.")
