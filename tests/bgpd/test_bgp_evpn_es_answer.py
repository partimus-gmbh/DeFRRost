# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnEsAnswer(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_es_answer"


# the cases of test_bgp_evpn_es_answer.c, in the order it runs them
CASES = [
    "a segment is local",
    "the group of a host route",
    "no group: the setting off, no MAC/IP route or no numbers",
    "the hosts are asked when an answer is another one",
    "the last EAD route of one kind goes: the host waits",
    "the EAD routes of both kinds go: the host goes by its next hop",
    "a host a peer has too: in LACP bypass nothing is said of the peer",
    "every event",
    "every pair of events",
    "found: the hosts of this node are not asked",
    "found: the copies in the bridge domain are not marked",
    "found: the hosts are asked before the flags are written",
    "found: the hosts are not imported into the tenant",
    "found: the ask ends at a host without a next hop",
    "found: the paths of a host are not sorted again",
    "found: the paths of a host that joins the segment are not sorted again",
    "found: the setting changes without an ask",
    "found: the group gets its numbers without an ask",
    "found: the segment leaves the tenant without an ask",
    "found: the group's hosts are asked with groups off",
    "found: the selection at the end of a restart skips the hosts asked in it",
]

for case in CASES:
    TestBgpEvpnEsAnswer.okfail(case)
