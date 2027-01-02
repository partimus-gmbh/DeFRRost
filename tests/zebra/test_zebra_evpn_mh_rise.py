# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhRise(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_rise"


# the checks of the program, in the order it runs them
CASES = [
    "by hand",
    "beside another node",
    "without an answer of the kernel",
    "behind a hold",
    "every sequence of facts and times",
    "fault: the port counts as up with the link",
    "fault: the port goes down with LACP",
    "fault: a port that is to be elected waits",
    "fault: a host without LACP is waited for in vain",
    "fault: nobody asks when the time is over",
    "fault: each look begins the time anew",
    "fault: the time goes on without a link",
    "fault: the port stays up without a link",
    "fault: bgpd hears nothing of a port that waits",
    "fault: bgpd hears that a port that waits is up",
    "fault: a node that is alone waits",
    "fault: a port that is up waits for a node that comes",
    "fault: no answer of the kernel counts as no LACP",
    "fault: the kernel is asked once and then after the limit",
    "fault: the host is looked at once and then after the limit",
    "fault: a port counts as up while this node keeps the host off it",
    "fault: the time runs while this node keeps the host off",
    "fault: bgpd hears that LACP is awaited while the port is held",
]

for case in CASES:
    TestZebraEvpnMhRise.okfail(case)

TestZebraEvpnMhRise.exit_cleanly()
