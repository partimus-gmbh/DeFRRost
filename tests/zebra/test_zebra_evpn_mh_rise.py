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
    "the states of a link",
    "the whole port by hand",
    "the whole port and the sign",
    "the whole port, every state with every fact",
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
    "fault: what was said on the old link counts",
    "fault: it is enough that this node hears the host",
    "fault: the role is taken from another node after a while of silence",
    "fault: a node that is alone waits for the two to hear each other",
    "fault: bgpd announces the ES route while the two do not hear each other",
    "fault: a port that is up goes down when the host is silent",
    "fault: a node that is elected waits when its link comes up",
    "fault: one missing answer ends a long wait",
    "fault: a kernel that never answers is waited for in vain",
    "fault: no answer counts as no LACP for the whole port",
    "fault: nobody looks whether the two hear each other",
    "fault: a silent host is looked at ten times a second for good",
    "fault: the end of a long wait is seen late",
    "fault: a time of silence counts as one of hearing",
    "fault: the whole port counts as up while it is held",
    "fault: a time of hearing goes on over a time in another mode",
]

for case in CASES:
    TestZebraEvpnMhRise.okfail(case)

TestZebraEvpnMhRise.exit_cleanly()
