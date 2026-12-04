# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_neighbor_transport.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredNeighborTransport(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


for case in [
    "nv, ttl-security removal refused behind the write",
    "nv, ttl-security removal leaves the group",
    "neighbor transport, ebgp-multihop refused by bgpd.c",
    "neighbor transport, timers refused by bgpd.c",
    "neighbor transport, ttl-security refused by bgpd.c",
    "neighbor transport, timers connect refused by bgpd.c",
    "neighbor transport, advertisement-interval refused by bgpd.c",
    "neighbor transport, local-as refused by bgpd.c",
    "neighbor transport, local-as refused by bgpd.c writes the cached sort",
]:
    TestBgpCfgStoredNeighborTransport.okfail(case)
