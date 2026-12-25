# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnEsPeers(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_es_peers"


# The cases in the order the program prints them.
for case in [
    "another preference of the only path",
    "another next hop of the only path",
    "another next hop and preference of the only path",
    "a better path with another next hop",
    "that path is withdrawn",
    "the only path loses its route target",
    "one of two originators of a VTEP goes",
    "every order of three events",
]:
    TestBgpEvpnEsPeers.okfail(case)
