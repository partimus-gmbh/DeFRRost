# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnTeach(frrtest.TestMultiOut):
    program = "./test_evpn_teach"


for case in [
    "every state and event",
    "the jobs of a look",
    "a MAC when its frame is due",
    "whose a VLAN is",
    "a list that waits while VLANs open",
    "fault: no second round",
    "fault: a MAC of the list is not asked for again",
    "fault: a frame that did not go out counts",
    "fault: nobody asks whether the port still serves the VLAN",
    "fault: another bridge domain is taken for the one before",
    "fault: a look begins anew",
    "fault: no pace",
    "fault: a host before a gateway",
    "fault: nothing is left for the hosts",
]:
    TestEvpnTeach.okfail(case)

TestEvpnTeach.onesimple("end.")
