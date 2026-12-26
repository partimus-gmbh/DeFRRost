# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnMobility(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_mobility"


for rule in [
    "static first, else the highest number, and its segment",
    "one route of the address is up to date",
    "the order of the routes changes nothing",
    "a route that is not judged neither goes nor makes one go",
    "number 0 and a binding stay beside another MAC",
    "the routes in use are the same in every order of arrival and withdrawal",
    "the numbers compared two by two depend on the order",
    "the own route counts while it is there, in every order",
    "none is in use only beside an own route that is up to date",
    "a last choice is out beside an own route that is up to date alone",
]:
    TestBgpEvpnMobility.okfail("evpn mobility, " + rule)
