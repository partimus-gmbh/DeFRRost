# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMember(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_member"


TENANTS = ["none", "default", "RED"]

TestZebraEvpnMember.okfail("a VNI nothing declares, the mode unset")
TestZebraEvpnMember.okfail("a VNI nothing declares, in model mode")

for tenant in TENANTS:
    for svi in ["none", "default", "RED", "unnamed"]:
        for subnets in ["unset", "disable", "enable"]:
            case = "tenant %s, SVI in %s, subnets %s" % (tenant, svi, subnets)
            TestZebraEvpnMember.okfail(case)
            TestZebraEvpnMember.okfail(case + ", the L3VNIs made after")

DECLARATIONS = [
    "tenant %s, subnets %s" % (tenant, subnets)
    for tenant in TENANTS
    for subnets in ["unset", "enable"]
]
for first in DECLARATIONS:
    for second in DECLARATIONS:
        TestZebraEvpnMember.okfail("%s, then %s" % (first, second))

TestZebraEvpnMember.okfail("no bridge domain declared, nothing is routed")
