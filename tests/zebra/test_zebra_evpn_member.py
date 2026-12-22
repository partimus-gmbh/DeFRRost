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

for case in [
    "late tenant: the prefix goes out without an L3VNI",
    "late tenant: no instance takes the prefix",
    "late tenant: an L3VNI whose SVI is down is not announced",
    "late tenant: the instance starts empty",
    "late tenant: the request brings the prefix and no L3VNI",
    "late tenant: the instance has the prefix",
    "late tenant: a request for any L3VNI brings the same",
    "late tenant: a request for another L3VNI brings the same",
    "late tenant: the SVI's up brings the L3VNI",
    "late tenant: the instance has the L3VNI and the prefix",
    "late tenant: a request while the L3VNI is up brings it first",
    "late tenant: a request for another L3VNI leaves the one that is up out",
    "late tenant: a request while a full replay runs is answered at once",
    "late tenant: the full replay ends after it",
    "late tenant: the echo sweeps nothing of it",
    "late tenant: the bridge domain gone, the L3VNI alone stays",
    "late tenant: a request after it brings no prefix",
    "one prefix of two bridge domains is held once",
    "one of the two bridge domains gone, the prefix stays",
    "both bridge domains gone, the prefix goes",
    "bgpd's EVPN off: the late instance has nothing",
    "bgpd's EVPN on: the full replay brings both",
]:
    TestZebraEvpnMember.okfail(case)

for device in ["a device per VNI", "single VXLAN device"]:
    for case in [
        "its VLAN names the VNI",
        "the L3VNI made",
        "the VRF gone, 1",
        "the VRF back, 1",
        "the VRF gone, 2",
        "the VRF back, 2",
        "the VRF gone, 3",
        "the VRF back, 3",
        "the L3VNI retired",
        "the device gone",
        "a bridge domain on the VLAN",
        "its port down",
        "an L3VNI while the port is down",
        "the port's up announces the L3VNI",
        "a bridge domain again",
        "its SVI finds the instance",
    ]:
        TestZebraEvpnMember.okfail("%s: %s" % (device, case))

for case in [
    "the VLAN of a retired L3VNI takes the next VNI",
    "the retired L3VNI's device gone, the VLAN stays the next VNI's",
    "the SVI that comes last finds the next VNI",
]:
    TestZebraEvpnMember.okfail(case)
