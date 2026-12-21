# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnRt2Receive(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_rt2_receive"


VALUES = ["accept-symmetric", "strip-symmetric"]
EVENTS = [
    "the routes received",
    "the routes withdrawn",
    "the next hop unreachable",
    "the next hop reachable",
    "the L3VNI deleted",
    "the L3VNI added",
    "strip-symmetric",
    "accept-symmetric",
    "another import route target",
    "the import route target back",
    "a Router's MAC local",
    "the Router's MAC not local",
]
POLICY = [
    "strip-symmetric",
    "accept-symmetric",
    "another import route target",
    "the import route target back",
]

# The checks in the order the program prints them.
CHECKS = ["%s: %s, then every event" % (v, e) for v in VALUES for e in EVENTS]
CHECKS += [
    "%s, in one hold: %s, then %s" % (v, first, second)
    for v in VALUES
    for first in POLICY
    for second in POLICY
]
CHECKS += [
    "strip-symmetric before the L3VNI is added",
    "accept-symmetric after it",
    "committed: strip-symmetric at the node",
    "committed: accept-symmetric of the IP-VRF over it",
    "committed: strip-symmetric of the IP-VRF",
    "committed: the IP-VRF of a stripping tenant removed",
    "committed: the IP-VRF back without a value",
]
for check in CHECKS:
    TestBgpEvpnRt2Receive.okfail(check)
