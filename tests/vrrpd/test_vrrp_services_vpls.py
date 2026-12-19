# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVrrpServicesVpls(frrtest.TestMultiOut):
    program = "./test_vrrp_services_vpls"


CASES = [
    "a new bridge domain configures its set",
    "the same configuration changes nothing",
    "a changed priority applies the set again",
    "a tenant change renews the set",
    "the default VRF as tenant changed to T renews the set",
    "the tenant and the irb removed unconfigure the set",
    "the irb removed unconfigures the set",
    "the bridge domain deleted unconfigures the set",
]

for case in CASES:
    TestVrrpServicesVpls.okfail(case)
