# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpLabelNextHop(frrtest.TestMultiOut):
    program = "./test_bgp_label_next_hop"


TestBgpLabelNextHop.okfail(
    "a label goes with the next hop of the router that gave it out"
)
TestBgpLabelNextHop.okfail(
    "a route without a label gets none beside a foreign next hop"
)
TestBgpLabelNextHop.okfail(
    "a VPN route of another router goes out with its own next hop or not at all"
)
TestBgpLabelNextHop.okfail("the next hop of an EVPN route stays the end of its tunnel")
TestBgpLabelNextHop.okfail(
    "an address that comes or goes asks for the routes beside it alone"
)
TestBgpLabelNextHop.okfail("a show has no effect on what is announced and warned about")
