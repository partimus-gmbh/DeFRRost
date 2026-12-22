# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMember(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_member"


TENANTS = ["none", "default", "RED"]

for case in [
    "first mode: no instance before it",
    "first mode: the last commit's instance",
    "first mode: none of a commit before it",
    "first mode: it is announced once",
    "first mode: the cases ran to their end",
    "first mode: no underlay, the instance is held",
    "first mode: and not announced",
    "first mode: the underlay comes, it is bound",
    "first mode, no underlay: the cases ran to their end",
]:
    TestZebraEvpnMember.okfail(case)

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

for case in [
    "members: a bound instance lists its bridge domain",
    "members: an instance outlives its VRF and lists none",
    "members: a bridge domain made again joins no held instance",
    "members: the VRF back, the list is built",
    "members: the list names the instance that is there",
    "members: the cases ran to their end",
    "held: the instance stays",
    "held: its devices' events send nothing",
    "held: it takes in no router MAC and no next hop",
    "held: bound again it takes both in",
    "held: the cases ran to their end",
    "held: a single VXLAN device's port down is told to its next hops",
    "held: and to no bgpd",
    "held, single VXLAN device: the cases ran to their end",
    "readdressed: another MAC of the bridge",
    "readdressed: another tunnel address",
    "readdressed: a MAC-VLAN up",
    "readdressed: the MAC-VLAN down",
    "readdressed: a held instance sends nothing",
    "readdressed: bound again it has the address of now",
    "readdressed: the cases ran to their end",
    "session end: the instance stays bound",
    "session end: with graceful restart its remote state stays",
    "session end: without graceful restart it stays bound too",
    "session end: its remote state goes",
    "session end: the older one gone, the newer one is told",
    "session end: the newer one gone, the older one is told",
    "session end: the loss is the VRF's",
    "session end: the cases ran to their end",
    "identity: no VRF of the name",
    "identity: a VRF its id does not lead to is not bound",
    "identity: the operator is told of it",
    "identity: the VRF its id leads to is bound",
    "identity: the other one of the id is not",
    "identity: told once",
    "identity: it goes and every other VRF is found by its id",
    "identity: the VRF bound stays bound",
    "identity: the refused one with an id of its own is bound",
    "identity: and the other one still is",
    "identity: refused again it is told again",
    "identity: the cases ran to their end",
    "identity: an SVI in the refused VRF does not bring the other's L3VNI up",
    "identity: the bridge domain of an SVI in it is no member of the other's",
    "identity: and its subnet is not announced",
    "identity, an SVI: the cases ran to their end",
    "identity: the operator is told of a bridge domain's VRF",
    "identity, a bridge domain: the cases ran to their end",
    "identity: a bridge domain is told with the VRF of its SVI",
    "identity: that VRF refused, it is told with none, not with the other",
    "identity: nor when the SVI comes up again",
    "identity: with an id of its own the VRF is told again",
    "identity, a bridge domain's tenant: the cases ran to their end",
    "default VRF: its L3VNI is bound",
    "default VRF: and announced",
    "default VRF: the cases ran to their end",
    "subnets: the VRF renamed, nothing goes by itself",
    "subnets: another VRF's event, each goes once",
    "subnets: the name back, nothing comes by itself",
    "subnets: another VRF's event, each comes once",
    "subnets: renamed right after a commit, the prefix goes",
    "subnets: and the L3VNI with another VRF's event",
    "subnets: another id, the old one's go first",
    "subnets: the cases ran to their end",
    "named late: the subnet follows the VRF",
    "named late: the L3VNI is bound and has its member",
    "named late: the cases ran to their end",
    "table refused: no VRF, no L3VNI and no subnet",
    "table refused: the L3VNI is held",
    "table refused: with a table of its own all three",
    "table refused: the L3VNI is bound",
    "table refused: the cases ran to their end",
    "sessions: an SVI down is told",
    "sessions: the newest session is told",
    "sessions: a loss of an instance that was down is told once more",
    "sessions: the end of a held instance is not told",
    "sessions: it ended",
    "sessions: the cases ran to their end",
    "shutdown: a commit's change is the loss alone",
    "shutdown: the instance is held",
    "shutdown: none is made",
    "shutdown: the VRF gone and back sends no L3VNI",
    "shutdown: and binds none",
    "shutdown: the cases ran to their end",
    "break: the L3VNI is published",
    "break: the underlay away, the request is kept",
    "break: bgpd has the L3VNI and no binding",
    "break: the kept request is answered",
    "break: the answer alone sweeps nothing",
    "break: the echo of its SYNC does",
    "break: the cases ran to their end",
    "break, another id: the L3VNI is published",
    "break, another id: the underlay away, the request is kept",
    "break, another id: bgpd has the L3VNI and no binding",
    "break, another id: bgpd refuses the answer",
    "break, another id: and keeps the L3VNI",
    "break, another id: the cases ran to their end",
    "one commit: an L3VNI changed, a bridge domain retired",
    "one commit: the underlay moved with them",
    "one commit: the new L3VNI is bound",
    "one commit: the old one is gone",
    "one commit: the cases ran to their end",
    "selection: a VRF its id does not lead to is not selected",
    "selection: the operator is told of it",
    "selection, not found: the cases ran to their end",
    "selection: the underlay's VRF is selected",
    "selection: renamed away, EVPN stays on in it",
    "selection: a device then is served in the VRF selected",
    "selection: a third VRF's event ends it",
    "selection: with every VNI and L3VNI",
    "selection, renamed away: the cases ran to their end",
    "selection: renamed away and deleted, none is left",
    "selection: made again it is selected",
    "selection, deleted: the cases ran to their end",
    "selection: renamed into the name, a device sends nothing",
    "selection: and makes nothing in the default VRF",
    "selection: a commit that changes nothing selects it",
    "selection: with one full replay",
    "selection, renamed into, a commit: the cases ran to their end",
    "selection: renamed into the name, a third VRF's event selects it",
    "selection: with one full replay after it",
    "selection, renamed into, a VRF: the cases ran to their end",
    "selection: renamed into the name and gone, no VNI is told",
    "selection: none was selected",
    "selection, never selected: the cases ran to their end",
    "the domain removed: no L3 instance",
    "the domain removed: no L2 instance of its VNI",
    "domain removed: the cases ran to their end",
]:
    TestZebraEvpnMember.okfail(case)
