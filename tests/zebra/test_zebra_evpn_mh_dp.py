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
    "evidence: every three events",
    "evidence: a put that is refused stays",
    "evidence: a look that failed keeps it",
    "evidence: a mark at the key of a clear",
    "evidence: a drop of an earlier run",
    "evidence: another device under the number",
    "evidence: devices beside each other",
    "list: segments and what could do something",
    "index: every three rhythms of passes",
    "index: a delete that takes 1.5 s",
    "index: taken over from markers",
    "index: the qdiscs are not read",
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
    "fault: a put is not entered",
    "fault: a look that failed empties the evidence",
    "fault: a new device keeps the evidence of the old",
    "fault: a part of the mark's byte counts as nothing",
    "fault: the mark of a peer marker is not read",
    "fault: a mark at a bridge's clear marks",
    "fault: a mark at an access port's clear is a clear",
    "fault: no drop is of an earlier run",
    "fault: a later look makes a drop an old one",
    "fault: a port without a bridge is not asked",
    "fault: the bridge of a stray filter is not asked",
    "fault: a device that was never read is forgotten",
    "fault: a device that was never read starts the rest anew",
    "fault: an index is free when its peer goes",
    "fault: an index does not rest",
    "fault: one pass is enough for the rest",
    "fault: an index that is held is waited for",
    "fault: the index keeps one of two addresses",
]:
    TestZebraEvpnMhDp.okfail(case)
