# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhDp(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_dp"


# the checks of test_zebra_evpn_mh_dp.c, in the order it runs them
for case in [
    "role: every input with up to two peers",
    "role: nine to twelve peers",
    "role: two nodes, one forwards",
    "role: three nodes, one forwards",
    "role: IPv6 addresses",
    "role: the texts of the reasons",
    "port: every two events from every state",
    "port: a message that was refused",
    "port: the eleventh peer comes and goes",
    "fault: the address comparison is turned round, two nodes",
    "fault: the address comparison is turned round, three nodes",
    "fault: only the first peer is looked at",
    "fault: only ten peers are looked at",
    "fault: a peer that leaves votes",
    "fault: a peer without an ES route votes",
    "fault: bypass keeps the filters",
    "fault: a port that is down is open",
    "fault: the backup group is told one change late",
    "fault: another bridge is not seen",
    "fault: another device is not seen",
    "fault: a port with peers is not told again",
]:
    TestZebraEvpnMhDp.okfail(case)
