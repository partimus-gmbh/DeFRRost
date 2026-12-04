# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cli_flags.c adds to the program, in the
# order the program prints them.
class TestBgpNeighborCliFlags(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cli"


for case in [
    "disable-connected-check on the interface neighbor",
    "its removal on the interface neighbor",
    "strict-capability-match beside override-capability",
    "override-capability beside strict-capability-match",
    "removal of shutdown without the flag frees the message",
    "removal of shutdown with the flag frees the message first",
    "shutdown with a message on a session",
    "fqdn removed",
    "fqdn set",
    "fqdn removed on the group",
    "software-version latest-encoding set",
    "software-version removed",
    "link-local set",
    "link-local removed",
    "extended-nexthop set",
    "extended-nexthop removed",
    "extended-nexthop on the interface neighbor does nothing",
    "extended-nexthop removal on the interface neighbor",
    "extended-nexthop set on the group",
    "ip-transparent without update-source",
    "ip-transparent with update-source",
    "ip-transparent removed without update-source",
]:
    TestBgpNeighborCliFlags.okfail("flags, %s" % case)
