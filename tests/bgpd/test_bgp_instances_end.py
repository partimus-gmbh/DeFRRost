# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpInstancesEnd(frrtest.TestMultiOut):
    program = "./test_bgp_instances_end"


# The cases, in the order the program prints them.
for tenants in (1, 10, 100):
    for case in [
        "a leak hold that changes nothing",
        "a leak hold that installs every import",
        "an EVPN hold that installs every tenant",
        "a commit with other route-targets",
        "the end of the process",
    ]:
        for what in ["entries passed in lists", "route-targets looked for"]:
            TestBgpInstancesEnd.okfail("%d tenants, %s, %s" % (tenants, case, what))
    for what in ["holds that publish", "walks of the VPN table", "instances left"]:
        TestBgpInstancesEnd.okfail(
            "%d tenants, the end of the process, %s" % (tenants, what)
        )
