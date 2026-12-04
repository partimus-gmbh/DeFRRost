# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cli_transport.c adds to the program, in the
# order the program prints them.
class TestBgpNeighborCliTransport(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cli"


for case in [
    "ebgp-multihop on the interface neighbor",
    "ebgp-multihop beside ttl-security",
    "ebgp-multihop on the group beside a member's ttl-security",
    "ebgp-multihop set",
    "ebgp-multihop removed",
    "update-source on the interface neighbor",
    "update-source removed on the interface neighbor",
    "update-source of a prefix",
    "update-source of an address",
    "port set",
    "port changed while set resets nothing",
    "port removed keeps the flag",
    "interface of an unknown neighbor",
    "interface of the dynamic neighbor",
    "timers with a holdtime of 2",
    "timers connect set",
    "timers connect removed",
    "ttl-security of 2 hops on the interface neighbor",
    "ttl-security of 1 hop on the interface neighbor",
    "ttl-security beside ebgp-multihop",
    "ttl-security set",
    "ttl-security removed",
    "local-as of the instance's AS",
    "local-as of the instance's AS on the group",
    "local-as of the dynamic neighbor",
    "local-as removed where none is set",
    "local-as of the instance's AS refreshes the cached sort",
    "local-as set",
    "local-as no-prepend set",
    "local-as replace-as set",
    "local-as dual-as set",
    "local-as changed while set resets nothing",
    "local-as removed",
    "local-as removed on a member with its own",
    "local-as removed on a member that only inherits it",
]:
    TestBgpNeighborCliTransport.okfail("transport, %s" % case)
