# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestEvpnOwnAsk(frrtest.TestMultiOut):
    program = "./test_evpn_own_ask"


for case in [
    "1,000 MACs are in every VLAN now: one short event",
    "each is in its own VLAN again: one short event",
    "1,000 events of one VLAN each: short together",
    "no device has the MAC",
    "the SVI takes it: its own bridge domain refuses the route",
    "no other one does",
    "the same with more routes than notes",
    "the SVIs give it up: the routes are in",
    "a port takes it: each bridge domain refuses its route",
    "the port goes: the routes are in",
    "a MAC of another bridge domain",
    "the instance comes to its VLAN and refuses the route",
    "the device there gives it up: the instance is asked at its new place",
    "an instance that ended is asked nothing",
]:
    TestEvpnOwnAsk.okfail(case)

TestEvpnOwnAsk.onesimple("end.")
