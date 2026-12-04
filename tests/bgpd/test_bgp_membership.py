# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpMembership(frrtest.TestMultiOut):
    program = "./test_bgp_membership"


# The cases in the order the program prints them.
for case in [
    "a classic peer answers by its bgpd group",
    "a membership is set and cleared without a session action",
    "match peer and match src-peer find a member by its group's name",
    "show, lookup and clear find a member by its group's name",
    "different groups, different update groups, a move keeps the session",
    "a deleted membership and a deleted peer leave nothing behind",
]:
    TestBgpMembership.okfail("membership, %s" % case)
