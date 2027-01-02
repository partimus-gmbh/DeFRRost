# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhHosts(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_hosts"


# the checks of test_zebra_evpn_mh_hosts.c, in the order it runs them
CASES = [
    "hosts: every state, all facts, every event",
    "hosts: every two steps",
    "hosts: every row the bridge learns",
    "hosts: the number behind the routes that are kept",
    "hosts: a route of the same segment",
    "hosts: a VLAN that left the port",
    "fault: a report without a look",
    "fault: a new number of the word is not seen",
    "fault: the word that opens is not seen",
    "fault: every port counts as closed",
    "fault: a host is left",
    "fault: a row is left",
    "fault: the rows were not read",
    "fault: an old look counts",
    "fault: the report is lost",
    "fault: no look is asked for",
    "fault: no turn is asked for",
    "fault: the end of a VLAN is told before a look",
    "fault: the end of a VLAN is told before its rows went",
    "fault: each end of a VLAN says that it is closed",
    "fault: a host is taken behind the word",
    "fault: a refused row stays",
    "fault: the same segment is a move",
    "fault: the last number wraps",
    "fault: a route of any segment gives way",
]

for case in CASES:
    TestZebraEvpnMhHosts.okfail(case)
