# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnEsSettle(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_es_settle"


# The cases in the order the program prints them.
for case in [
    "a segment with two EVIs",
    "another preference",
    "the port goes down and up",
    "bypass comes and goes",
    "another originator address",
    "the same while the port is down",
    "the same in bypass",
    "the first EVI comes and the last one leaves",
    "other route targets of an EVI",
    "a fragment for each EVI and back",
    "the EVI of a second fragment leaves",
    "a VNI goes and comes",
    "no EAD per EVI routes and then some",
    "route targets for all EAD per ES routes",
    "another router ID",
    "the segment ends with its port down",
    "the entry goes and comes",
    "the entry comes after the segment",
    "the entry comes while the port is down",
    "LACP agrees behind the link",
    "the link goes while LACP is awaited",
    "bypass comes while LACP is awaited",
    "the segment ends while LACP is awaited",
    "another originator address while LACP is awaited",
    "the entry comes while LACP is awaited",
    "the domain goes and comes back",
    "every event behind every other one",
    "the VXLAN device loses its address",
    "without an address the router ID moves",
    "a route with our address is there first",
    "it comes behind ours",
    "it goes",
    "ours goes and comes beside it",
    "our address becomes that of another route",
    "the same with the routes of the neighbor",
    "the limit of a fragment goes with the domain",
    "no multipath in the table of the segment",
]:
    TestBgpEvpnEsSettle.okfail(case)
