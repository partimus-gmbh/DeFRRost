# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhSignal(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_signal"


# the checks of the program, in the order it runs them
CASES = [
    "by hand",
    "what else holds the links",
    "what is known of the host",
    "the sign: every fact at any time",
    "two links of a host with active-backup",
    "two links of a bond with LACP",
    "fault: a sign beside a VLAN that is open",
    "fault: a sign where the nodes share the VLANs",
    "fault: the word of the others does not count",
    "fault: no sign without LACP",
    "fault: the short timeout ends with the sign",
    "fault: nobody notices that no one answers",
    "fault: a link that is down is silent",
    "fault: an answer does not begin the time anew",
    "fault: a partner sets the links up",
    "fault: the links stay down when the node serves",
    "fault: a new zebra forgets that the links were held",
    "fault: a port held for the start has no sign",
    "fault: a link that was taken down comes up beside the sign",
    "fault: what is not known ends the sign",
    "fault: what is not known gives a sign",
    "fault: nobody says that something is not known",
    "fault: a broken link goes down for the sign",
    "fault: a host that ends its LACP is not noticed",
    "fault: a silent host loses a link that nobody wants down",
    "fault: a new zebra leaves a link down that nobody wants down",
    "fault: a question without an answer sets a link up",
    "fault: a port that the sign holds is not announced",
    "fault: the link has no time to come up",
    "fault: a link that does not come up is waited for",
    "fault: a link is waited for in each mode",
    "fault: another hold does not count",
    "fault: a link that joins is not told",
    "fault: a new zebra sets a link up before the sign",
    "fault: what others hold is announced",
    "fault: zebra ends behind a write that was refused",
    "fault: zebra ends behind a link that nobody has seen",
    "fault: the sign outlasts the segment",
]

for case in CASES:
    TestZebraEvpnMhSignal.okfail(case)

TestZebraEvpnMhSignal.exit_cleanly()
