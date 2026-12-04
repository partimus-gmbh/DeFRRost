# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cli_lifecycle.c adds to the program, in the
# order the program prints them.
class TestBgpNeighborCliLifecycle(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cli"


# The classic commands.
for case in [
    "remote-as makes a neighbor behind the listening",
    "remote-as of the dynamic neighbor listens, then refuses",
    "remote-as of a group, then the listening",
    "remote-as of the interface neighbor does not listen",
    "remote-as of a name that is neither",
    "removal of a group's AS",
    "removal of the AS of a name that is neither",
    "removal of an interface neighbor's AS resets its session",
    "interface neighbor made, then the listening",
    "v6only turned on for an interface neighbor that is there",
    "interface neighbor made with v6only",
    "interface neighbor made, then refused for the group",
    "interface neighbor bound to a group, then the listening",
    "interface neighbor in another group listens, then refuses",
    "interface named like a group",
    "group named like the interface neighbor",
    "group made",
    "member: the dynamic neighbor",
    "member: a name that is no neighbor",
    "member: a group that is not there",
    "member of another group",
    "member of its own group again listens",
    "new member of a group without an AS does not listen",
    "new member of a group with an AS, then the listening",
    "member with ebgp-multihop of a group with ttl-security",
]:
    TestBgpNeighborCliLifecycle.okfail("lifecycle, %s" % case)

# The checks and setters asked directly.
for case in [
    "remote-as check of an address",
    "remote-as check of a name that is neither",
    "remote-as check of a group",
    "remote-as check of an interface neighbor",
    "remote-as removal check of a name that is neither",
    "interface check of a group's name",
    "interface check of a new name",
    "group check of an interface neighbor's name",
    "group check of a new name",
    "member check of the dynamic neighbor",
    "member check with a group that is not there",
    "member check of a member of the group",
    "member check of a new neighbor",
    "member check of a member of another group",
    "member check of a name that is no neighbor",
    "member check of the interface neighbor, no group",
    "member check of the interface neighbor",
    "interface setter makes, then refuses for the group",
    "interface setter of a neighbor in place refuses for the group",
    "interface setter refused by the bind",
    "member setter refused by bgpd.c",
    "remote-as setter refused by bgpd.c",
    "remote-as setter of a name that is neither",
    "member setter of a name that is no neighbor",
]:
    TestBgpNeighborCliLifecycle.okfail("lifecycle, direct: %s" % case)
