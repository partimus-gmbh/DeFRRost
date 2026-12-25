# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMh(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh"


# the checks of test_zebra_evpn_mh.c, in the order it runs them
for case in [
    "a segment in no bridge",
    "its port comes into a bridge while the first election waits",
    "the wait is over",
    "the first peer, with the group behind it",
    "the peer again",
    "a peer that is preferred",
    "another preference that changes nothing",
    "the preferred peer goes",
    "the last peer goes, and the group",
    "a first peer that is preferred",
    "the bond goes into bypass",
    "and out of it",
    "the peer is preferred no more",
    "bypass of a node that forwards",
    "and its end",
    "the port goes down",
    "the port comes up",
    "the eleventh peer, more than can be filtered",
    "the twelfth",
    "the twelfth's place is free",
    "ten peers again",
    "the peer is preferred again",
    "the last address of the node goes",
    "a peer while there is none",
    "that peer goes",
    "an address again",
    "the port moves to another bridge at once",
    "the port leaves its bridge",
    "a change meanwhile",
    "the port comes back",
    "the segment is not on this node any more",
    "a peer of a remote segment",
    "a segment whose peers were there first",
    "order: the first election ran",
    "order: a second peer joins the group",
    "order: it goes, the port is told before the group",
    "order: the last peer goes, the port once and before the group ends",
    "order: a first peer, the group is there before the port refers to it",
    "next hop: a peer with its ES route alone",
    "next hop: it becomes one",
    "next hop: said again",
    "next hop: it is none any more",
    "next hop: its ES route goes too",
    "next hop: the only one ends, the peer stays",
    "next hop: this node is elected without any",
    "next hop: and is not",
    "next hop: a peer that was none goes",
    "next hop: one without an ES route is not elected",
    "next hop: its ES route comes behind",
    "another device of the same name: a peer said again tells its port",
    "another device of the same name: once",
    "configured first: the bond comes and is in bypass",
    "configured first: it has the preference",
    "configured first: a member is in bypass too",
    "configured first: the member is not any more, it stays configured",
    "bypass is configured no more",
    "a member is in bypass alone",
    "it is configured beside the member",
    "it is configured no more, the member still is in bypass",
    "none asks for bypass",
]:
    TestZebraEvpnMh.okfail(case)
