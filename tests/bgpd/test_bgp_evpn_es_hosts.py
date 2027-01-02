# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnEsHosts(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_es_hosts"


# the cases of test_bgp_evpn_es_hosts.c, in the order it runs them
for case in [
    "what a route does about its segment",
    "every event from every state",
    "found: a route that no bridge domain takes is not looked at",
    "found: a route without a next hop is not looked at",
    "found: the routes in the table are not looked at when EVPN comes",
    "found: the hosts are not asked when EVPN comes",
    "found: the routes stay on their segments when EVPN goes",
    "found: the routes leave their segments before they are asked",
    "found: a setting that goes with EVPN has a route join again",
    "found: a segment is local without EVPN",
]:
    TestBgpEvpnEsHosts.okfail(case)
TestBgpEvpnEsHosts.exit_cleanly()
