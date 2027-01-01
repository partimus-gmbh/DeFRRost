# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnOutdated(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_outdated"


for case in [
    "the newest routes alone are used",
    "the leaves of a segment stay together",
    "static ones first, a default gateway is not judged",
    "the routes of several MACs",
    "an IP prefix route is not judged",
]:
    for where in ["the tenant", "the VPN table", "a tenant that imports from it"]:
        TestBgpEvpnOutdated.okfail("evpn outdated, %s, %s" % (case, where))
for case in [
    "a route that cannot be used says nothing",
    "a route changes its number",
]:
    TestBgpEvpnOutdated.okfail("evpn outdated, %s, the tenant" % case)
for where in ["the tenant", "the VPN table", "a tenant that imports from it"]:
    TestBgpEvpnOutdated.okfail(
        "evpn outdated, the own host has the address, %s" % where
    )
for where in ["the tenant", "the VPN table", "a tenant that imports from it"]:
    TestBgpEvpnOutdated.okfail("evpn outdated, the last choice, %s" % where)
for where in ["the VPN table", "a tenant that imports from it"]:
    TestBgpEvpnOutdated.okfail(
        "evpn outdated, two tenants are not compared, %s" % where
    )
TestBgpEvpnOutdated.okfail(
    "evpn outdated, two tenants import from each other, each of them"
)
