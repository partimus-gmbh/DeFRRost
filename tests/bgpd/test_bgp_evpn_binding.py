# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnBinding(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_binding"


for rule in [
    "a path is bound when its MAC is",
    "one path binds each MAC that is bound",
    "ignore binds nothing",
    "two received MACs are a conflict, the own gateway is none",
    "the order of the paths changes nothing",
    "a conflict begins and is over by turns",
    "ten lines a minute, the next one counts the rest",
]:
    TestBgpEvpnBinding.okfail("evpn binding, " + rule)
