# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestStaticModelBfdSession(frrtest.TestMultiOut):
    program = "./test_static_model_bfd_session"


PLACES = [
    "one l3vpn",
    "two l3vpns of two VRFs",
    "two l3vpns, the second leaking into the first one's VRF",
    "one l3vpn, the second leaking into another VRF",
]
FAMILIES = ["IPv4", "IPv6 global", "IPv6 link-local"]

for place in PLACES:
    for family in FAMILIES:
        TestStaticModelBfdSession.okfail("pairs: %s, %s" % (place, family))
        TestStaticModelBfdSession.okfail("answers: %s, %s" % (place, family))

TestStaticModelBfdSession.okfail("time: 20000 routes over 20000 gateways")
TestStaticModelBfdSession.okfail("time: 2000 routes over one gateway")
TestStaticModelBfdSession.okfail(
    "time: 2000 routes over one gateway on 2000 interfaces"
)
TestStaticModelBfdSession.okfail(
    "time: 10000 routes over one gateway on 10000 interfaces, near n log n"
)
