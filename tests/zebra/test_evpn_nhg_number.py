# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNhgNumber(frrtest.TestMultiOut):
    program = "./test_evpn_nhg_number"


for case in [
    "a number, each event in each state",
    "what is of no range",
    "the lowest free number of its kind",
    "all numbers are in use",
    "zebra, another program and the kernel in every order",
]:
    TestEvpnNhgNumber.okfail(case)
