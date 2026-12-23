# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnBdLink(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_bd_link"


# The checks in the order the program prints them.
for check in [
    "the decision is the table's for every input",
    "the step leads from every link to every other",
    "every reason has a text of its own",
    "every link is the one computed from nothing, a stale bridge domain keeps its own",
    "the list of an instance holds exactly the bridge domains linked to it",
    "a bridge domain without a vrf is never linked",
    "a second look changes nothing",
    "nobody is linked to an instance after its L3VNI is withdrawn or it ends",
    "a reconnect with an unchanged replay changes no link at any step",
    "an L3VNI's add visits each bridge domain of its tenant once and no other",
    "the index is the one built from the bridge domains",
    "a link that is the same after an event was not touched",
    "nobody is linked after bgpd ends",
    "fault found: no look at zebra's add",
    "fault found: no look at an add that changes nothing",
    "fault found: no look at zebra's delete",
    "fault found: no look at the echo of a replay",
    "fault found: no look at the publication of an L3VNI",
    "fault found: no vrf is taken for vrf default",
    "fault found: stale is not published",
    "fault found: a stale one gets a new link",
    "fault found: the IP-VRF's binding asked for the instance's L3VNI",
    "fault found: any L3VNI the instance holds will do",
    "fault found: the routed interface not asked",
    "fault found: the SVI of zebra's last add asked for the VNI's",
    "fault found: the Linux VRF compared for the tenant",
    "fault found: the first link kept",
    "fault found: a withdrawal leaves the last of the list",
    "fault found: the index keeps an object that ended",
    "fault found: an L3VNI's add walks all bridge domains",
    "fault found: an instance that is ending is taken",
]:
    TestBgpEvpnBdLink.okfail(check)
