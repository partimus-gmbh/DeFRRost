# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhYield(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_yield"


# the checks of the program, in the order it runs them
CASES = [
    "one port, every state with every fact",
    "a segment, every state that it gets into",
    "a node can not tell a host without LACP from one that another node hears",
    "fault: what the kernel shows of the old link counts as heard",
    "fault: what was heard on the old link counts on the new one",
    "fault: nobody looks whether LACP is lost",
    "fault: a port that can not be given to another node is asked all the time",
    "fault: no answer of the kernel counts as LACP that is lost",
    "fault: a node that does not serve gives the port away",
    "fault: a port stays closed when the host is heard again",
    "fault: the node that serves keeps the role without LACP",
    "fault: it is enough that the node hears the host",
    "fault: the ES route goes before the port is closed",
    "fault: the role is given away with no other node there",
    "fault: the role is given to a node that is gone by what zebra has not read yet",
    "fault: the role is given to a node of the session before",
    "fault: a node stays away for one that is a next hop and no more",
    "fault: a node comes back beside another one without LACP",
    "fault: a node that gave the role away forgets that the host speaks LACP",
    "fault: a host that was never heard has lost LACP",
    "fault: two nodes give the role to each other again and again",
    "fault: a node that gave the role away keeps it when one more comes",
    "fault: a silent link that is set down brings the role back",
]

for case in CASES:
    TestZebraEvpnMhYield.okfail(case)

TestZebraEvpnMhYield.exit_cleanly()
