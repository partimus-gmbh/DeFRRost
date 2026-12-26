# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnTenantImport(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_tenant_import"


for case in (
    "no numbers for groups yet: the hosts of two segments go by next hop:",
    "zebra names the numbers: each host goes by the group of its segment:",
    "zebra names the numbers: it has both groups, behind their neighbor:",
    "the hosts of two segments go: zebra has no group:",
):
    TestBgpEvpnTenantImport.okfail(case)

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
    "MAC/IP of GRE and VXLAN",
    "MAC/IP of GRE and MPLS",
    "MAC/IP of GRE in a community that is not transitive",
    "MAC/IP of VXLAN with the attribute of GRE",
    "MAC/IP of GRE with the attribute of VXLAN",
    "IP prefix of GRE and VXLAN",
    "IP prefix of GRE and MPLS",
    "IP prefix of VXLAN in a community that is not transitive",
    "IP prefix with the attribute of VXLAN alone",
    "IP prefix with a gateway IP and no encapsulation",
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

# treated as withdrawn at their receipt: no event makes the import ask for them
WITHDRAWN = [
    "IP prefix with a multicast router MAC",
    "IP prefix with nothing to forward by",
    "IP prefix with an ESI and a gateway IP",
]

FAMILIES = ("IPv4", "IPv6")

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
for form in FORMS:
    for family in FAMILIES:
        for when in (
            "its next hop comes back",
            "the import route target comes back",
            "the tenant strips",
            "the tenant accepts again",
        ):
            if form not in WITHDRAWN:
                TestBgpEvpnTenantImport.okfail("%s, %s, %s:" % (form, family, when))
for family in FAMILIES:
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
for kind in ("MAC/IP", "IP prefix"):
    for check in (
        "the VRF id goes: the %s route withdrawn:",
        "the VRF id goes: the %s route changes and stays usable:",
        "the VRF id goes: the %s route has no label of the tenant now:",
        "the L3VNI comes with the VRF id: the %s route:",
    ):
        TestBgpEvpnTenantImport.okfail(check % kind)
for kept in ("without", "with"):
    for kind in ("MAC/IP", "IP prefix"):
        TestBgpEvpnTenantImport.okfail(
            "nothing changed: the copy of the %s route %s a kept community:"
            % (kind, kept)
        )
for kind in ("MAC/IP", "IP prefix", "IP prefix with a gateway IP and a router MAC"):
    for family in FAMILIES:
        for case in (
            "the router MAC of the copy",
            "its router MAC becomes local",
            "its router MAC is not local again",
            "the tenant takes its router MAC",
            "the tenant has another one again",
        ):
            TestBgpEvpnTenantImport.okfail("%s, %s: %s:" % (kind, family, case))
for family in FAMILIES:
    TestBgpEvpnTenantImport.okfail(
        "a gateway, %s: no address of the VTEP is left:" % family
    )
for kind in ("MAC/IP", "IP prefix"):
    for case in (
        "the %s route with another label and router MAC:",
        "the %s route without a router MAC:",
        "a second end of the %s route's copy:",
    ):
        TestBgpEvpnTenantImport.okfail("removed and not reaped: " + case % kind)
for kind in ("MAC/IP", "IP prefix"):
    for order in ("before the other", "after the other"):
        for case in (
            "it is imported",
            "the other is not",
            "it stays when the other goes",
            "no copy when it goes",
        ):
            TestBgpEvpnTenantImport.okfail(
                "two paths, the usable %s route %s: %s:" % (kind, order, case)
            )
for family in FAMILIES:
    for case in (
        "a new copy, it does not resolve",
        "a copy that comes back, it does not resolve",
        "a new copy, it resolves",
        "another label",
        "another gateway, that one does not resolve",
        "a gateway where there was none, it does not resolve",
    ):
        TestBgpEvpnTenantImport.okfail(
            "the word on a gateway, %s: %s:" % (family, case)
        )
for kind in ("MAC/IP", "IP prefix"):
    for case in (
        "the %s route loses the tenant's route target:",
        "the %s route has the tenant's route target again:",
    ):
        TestBgpEvpnTenantImport.okfail(case % kind)
for case in (
    "a policy sets the router MAC of a route without one:",
    "the router MAC a policy replaced becomes local:",
    "the router MAC a policy set becomes local:",
    "the router MAC a policy set is not local again:",
    "a policy takes the router MAC:",
    "a policy sets a group router MAC on a route with a gateway IP:",
    "a policy sets a gateway IP of zero:",
    "a policy takes the second label:",
    "a policy sets the second label to zero:",
    "a policy sets the second label of a route of GRE and VXLAN to zero:",
    "a policy changes, no route stored: the copy is that of the policy before:",
    "a policy changes, no route stored: the neighbor sends the route again:",
    "a policy refuses the route:",
    "a policy changes, the route stored: it sets another router MAC:",
    "a policy changes, the route stored: it takes the router MAC:",
    "a policy changes, the route stored: there is none:",
):
    TestBgpEvpnTenantImport.okfail(case)
for family in FAMILIES:
    for case in (
        "the host's router MAC",
        "the host has another router MAC",
        "the host has none now",
        "a host with a router MAC after one without",
        "a host with a router MAC after one with a group MAC",
        "the first router MAC stays",
        "its host goes, another has one",
        "the host moves to another one",
    ):
        TestBgpEvpnTenantImport.okfail("a segment's next hop, %s: %s:" % (family, case))
    for case in (
        "used",
        "the segment leaves the tenant",
        "the segment joins the tenant",
        "the groups off",
        "the groups off, a host without a router MAC",
        "the groups on",
        "the groups on, a host without a router MAC",
        "its members name the L3VNI",
        "a prefix route after a host in one UPDATE",
        "a prefix route before a host in one UPDATE",
    ):
        TestBgpEvpnTenantImport.okfail("a segment's group, %s: %s:" % (family, case))
    for case in (
        "zebra is told its end",
        "nothing is told of it without the L3VNI",
        "it is told again",
        "it is told with a repeated add too",
        "it goes with the route",
    ):
        TestBgpEvpnTenantImport.okfail(
            "a next hop a copy still has, %s: %s:" % (family, case)
        )
for family in FAMILIES:
    for kind in ("MAC/IP", "IP prefix"):
        TestBgpEvpnTenantImport.okfail(
            "an Ethernet A-D route with an ESI of zero, %s: the %s route:"
            % (family, kind)
        )
for family in FAMILIES:
    for case in (
        "no host, no group",
        "its first host starts the group",
        "not the one of the other family",
        "its only host loses the second label",
        "the second label is back",
        "one of its two hosts goes",
        "its Ethernet A-D route goes",
        "its Ethernet A-D route comes back",
        "the groups off",
        "the groups on",
        "the tenant asks again",
        "a route leaked from another VRF uses no group",
        "nor does the copy in the bridge domain",
        "its last host goes",
    ):
        TestBgpEvpnTenantImport.okfail("a VTEP of a segment, %s: %s:" % (family, case))
for family in FAMILIES:
    for case in (
        "with its first leaf",
        "not for a leaf without a router MAC",
        "once for the leaf's router MAC",
        "once without a leaf that goes",
        "once for a leaf that is back with its hosts",
        "once without the leaf that has no host",
        "not for the end of a leaf without a router MAC",
    ):
        TestBgpEvpnTenantImport.okfail("a group is said, %s: %s:" % (family, case))
for family in FAMILIES:
    for case in (
        "the group ends, zebra is told of its host",
        "the group starts, zebra is told of its host",
        "the groups off, the segment leaves the tenant: not a word",
        "the groups off, the segment joins the tenant: not a word",
    ):
        TestBgpEvpnTenantImport.okfail("%s: %s:" % (family, case))
for family in FAMILIES:
    TestBgpEvpnTenantImport.okfail(
        "a copy goes without a step, %s: the event runs:" % family
    )
    for case in ("with its host", "the copy has another router MAC"):
        TestBgpEvpnTenantImport.okfail("a VTEP joins a group, %s: %s:" % (family, case))
    for case in (
        "the segment leaves the tenant",
        "the segment's routes go",
        "the tenant ends",
        "the tenant's next hops end",
    ):
        TestBgpEvpnTenantImport.okfail(
            "a copy goes without a step, %s: %s:" % (family, case)
        )
for number in (
    "the same number",
    "another number",
    "the other number again",
    "the first number",
):
    TestBgpEvpnTenantImport.okfail("the L3VNI is added with %s of its SVI:" % number)
for case in (
    "the site of origin becomes the node's own:",
    "its segment becomes local meanwhile:",
    "the site of origin is another one again:",
    "its segment is not local again:",
):
    TestBgpEvpnTenantImport.okfail(case)
UNDERLAY = (
    "the VTEP of a received route is reached there",
    "a route of this node is of the same underlay",
)
for case in UNDERLAY:
    TestBgpEvpnTenantImport.okfail("underlay default: %s:" % case)
for case in (
    "the default VRF a tenant: the copy in the bridge domain has no group:",
    "the default VRF a tenant, the groups off: nothing waits in the bridge domain:",
    "the default VRF a tenant, the groups on: nothing waits in the bridge domain:",
):
    TestBgpEvpnTenantImport.okfail(case)
for family in FAMILIES:
    for case in (
        "a route for the VPN table has no copy",
        "nor when the tenant asks again",
    ):
        TestBgpEvpnTenantImport.okfail("no default instance, %s: %s:" % (family, case))
for case in UNDERLAY:
    TestBgpEvpnTenantImport.okfail("underlay UNDER: %s:" % case)
TestBgpEvpnTenantImport.onesimple("end.")
