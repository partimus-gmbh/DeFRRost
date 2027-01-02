# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpStaticNetworks(frrtest.TestMultiOut):
    program = "./test_bgp_static_networks"


# The cases in the order the program prints them.
cases = [
    "an RD's table goes in the event after its last network",
    "an RD's table whose network a walker holds goes when it lets go",
    "an RD's table that gets a network again before the event stays",
]

# Each case on the IPv4 VPN networks (RDs in a trie), then on EVPN (unique
# mode), then on the IPv4 ENCAP networks.
for mode in ["", "in unique mode, ", "in ENCAP, "]:
    for case in cases:
        TestBgpStaticNetworks.okfail("static networks, %s%s" % (mode, case))
TestBgpStaticNetworks.okfail(
    "static networks, the end of the instance withdraws an IPv6 VPN and an EVPN network in their RIBs"
)
