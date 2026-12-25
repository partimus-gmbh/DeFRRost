# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnNhgMember(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_nhg_member"


# The checks in the order the program prints them.
for check in [
    "the copy a MAC came from stays while it has a usable one",
    "else the first copy with a usable MAC is taken",
    "no usable MAC, no copy and no MAC",
    "the step of a group is the table's",
    "a VTEP without an address has no gateway",
    "an IPv4 VTEP for IPv4 hosts",
    "an IPv4 VTEP for IPv6 hosts is mapped",
    "zebra has the state's groups and neighbors after every event",
    "zebra has the state's groups and neighbors after every two events",
    "no group ever has a member without a router MAC",
    "the same event again tells zebra nothing",
]:
    TestBgpEvpnNhgMember.okfail(check)
