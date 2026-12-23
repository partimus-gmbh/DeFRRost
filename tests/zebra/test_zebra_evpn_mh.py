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
]:
    TestZebraEvpnMh.okfail(case)
