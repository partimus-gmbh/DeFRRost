# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNhMac(frrtest.TestMultiOut):
    program = "./test_evpn_nh_mac"


# the checks of the program, in the order it runs them
CASES = [
    "every event in every state of a next hop's holders",
    "every event in every state of a device's tenants",
    "fault, a router MAC stays while any holder is left",
    "fault, a holder that names none any more is not heard",
    "fault, the oldest word counts",
    "fault, a repeat is news",
    "fault, the word of an older session counts as much",
    "fault, a newer session that says the same is not heard",
    "fault, a tenant that comes takes the neighbor",
    "fault, a tenant that ends leaves its router MAC",
    "fault, a tenant that goes down leaves its router MAC",
    "fault, a tenant that comes up is not seen",
    "fault, another router MAC of a tenant is not seen",
    "fault, a tenant that is down counts",
    "fault, always the router MAC of the first tenant",
    "fault, the last tenant is the next one",
    "fault, the next tenant is the one that came last",
    "fault, a tenant without a router MAC has the neighbor still",
    "fault, no time behind the last tenant",
    "fault, the end of the device is not seen",
    "fault, a device that goes down has another tenant's router MAC",
]

for case in CASES:
    TestEvpnNhMac.okfail(case)
