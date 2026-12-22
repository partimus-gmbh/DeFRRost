# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnTenantImport(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_tenant_import"


FORMS = [
    "MAC/IP with two labels and a router MAC",
    "MAC/IP without an encapsulation",
    "MAC/IP of the reserved tunnel type",
    "MAC/IP of VXLAN and MPLS",
    "MAC/IP with one label",
    "MAC/IP with a second label of zero",
    "MAC/IP without a router MAC",
    "MAC/IP with a router MAC of zero",
    "MAC/IP with a multicast router MAC",
    "MAC/IP with a broadcast router MAC",
    "MAC/IP of GRE alone",
    "MAC/IP of MPLS alone",
    "IP prefix with a label and a router MAC",
    "IP prefix of VXLAN and MPLS",
    "IP prefix with a gateway IP",
    "IP prefix with a gateway IP, of GRE alone",
    "IP prefix without an encapsulation",
    "IP prefix of the reserved tunnel type",
    "IP prefix without a router MAC",
    "IP prefix with a router MAC of zero",
    "IP prefix with a label of zero",
    "IP prefix with an ESI",
    "IP prefix of GRE alone",
    "IP prefix with a multicast router MAC",
    "IP prefix with nothing to forward by",
    "IP prefix with an ESI and a gateway IP",
]

for form in FORMS:
    for family in ("IPv4", "IPv6"):
        for when in (
            "new",
            "the tenant asks again",
            "withdrawn after it",
            "in the place of a usable route",
            "withdrawn in the place of it",
        ):
            TestBgpEvpnTenantImport.okfail("%s, %s, %s:" % (form, family, when))
TestBgpEvpnTenantImport.okfail("the bridge domain has its copy of every MAC/IP route:")
for family in ("IPv4", "IPv6"):
    for step in (
        "a second label",
        "then zero",
        "then the first again",
        "then none",
        "then another",
    ):
        TestBgpEvpnTenantImport.okfail("the labels of a copy, %s: %s:" % (family, step))
for tenant in ("RED", "BLUE"):
    for kind in ("MAC/IP", "IP prefix"):
        TestBgpEvpnTenantImport.okfail(
            "%s without a VRF id: the %s route in the other tenant:" % (tenant, kind)
        )
for kept in ("without", "with"):
    for kind in ("MAC/IP", "IP prefix"):
        TestBgpEvpnTenantImport.okfail(
            "nothing changed: the copy of the %s route %s a kept community:"
            % (kind, kept)
        )
for family in ("IPv4", "IPv6"):
    for case in (
        "the host's router MAC",
        "the host has another router MAC",
        "the host has none now",
        "a host with a router MAC after one without",
    ):
        TestBgpEvpnTenantImport.okfail("a segment's next hop, %s: %s:" % (family, case))
TestBgpEvpnTenantImport.onesimple("end.")
