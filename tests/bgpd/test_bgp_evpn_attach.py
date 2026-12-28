# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnAttach(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_attach"


# The checks in the order the program prints them.
for check in [
    "an attached domain stays or leaves, another one is taken or not",
    "an instance is taken once it is made, for a domain that is enabled",
    "a domain stays that is the same over the same instance",
    "one leaves with its instance, whatever else changes",
    "nobody is told when bgpd ends",
]:
    TestBgpEvpnAttach.okfail(check)
