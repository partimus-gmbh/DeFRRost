# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestBgpEvpnImportChanges(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_import_changes"


for change in (
    "the DF raises its preference",
    "the DF lowers its preference and stays the DF",
    "the DF gives its role to this node",
    "the neighbor takes the role",
    "the neighbor raises its preference and stays behind",
    "the same preference again",
):
    for what in ("nothing is told of the neighbor", "the copy"):
        TestBgpEvpnImportChanges.okfail("%s: %s:" % (change, what))
for route in ("per ES", "per EVI"):
    for what in ("zebra", "the copy"):
        TestBgpEvpnImportChanges.okfail(
            "another community of the A-D %s route: %s:" % (route, what)
        )
for what in (
    "all routes of the neighbor gone",
    "all routes of the neighbor back",
    "another next hop of the ES route",
    "the next hop of the ES route lost",
    "the next hop of the ES route back",
    "the stale ES route swept",
    "the ES route refused in an update",
    "a host reaped with its table",
):
    TestBgpEvpnImportChanges.okfail("%s:" % what)
for kind in ("without communities", "without a route target"):
    for what in (
        "an ES route %s after the segment, withdrawn",
        "an ES route comes to be %s",
        "an ES route that came to be %s, withdrawn",
        "an ES route %s: the same before and after the segment",
        "an ES route %s before the segment, withdrawn: the copy",
        "an ES route %s before the segment, withdrawn: zebra",
    ):
        TestBgpEvpnImportChanges.okfail("%s:" % (what % kind))
for change in ("a higher mobility sequence", "a color", "the same route again"):
    for what in ("no copy is taken away", "the copy in the VPN table"):
        TestBgpEvpnImportChanges.okfail("a host with %s: %s:" % (change, what))
    TestBgpEvpnImportChanges.okfail("the host withdrawn:")
for what in (
    "an IP prefix route with VXLAN",
    "it loses the encapsulation",
    "it has the encapsulation again",
    "it loses its route target and keeps a community",
    "it loses all communities",
    "it is withdrawn without the encapsulation",
):
    TestBgpEvpnImportChanges.okfail("%s:" % what)
for event in (
    "a VRF imports before the route comes",
    "the VRF stops",
    "the VRF imports again",
    "the route is withdrawn",
    "no VRF imports the route that comes",
    "a VRF imports after the route came",
    "the route comes while the VRF is not in the kernel",
    "the VRF comes in the kernel",
):
    for what in ("the copy in the VPN table", "the copy in the VRF"):
        TestBgpEvpnImportChanges.okfail("%s: %s:" % (event, what))
TestBgpEvpnImportChanges.okfail(
    "the VRF comes twice in one turn of the event loop: one walk:"
)
for what in ("the copy in the VPN table", "the copy in the VRF"):
    TestBgpEvpnImportChanges.okfail("the VRF is there again: %s:" % what)
for what in (
    "the VPN table keeps routes that nobody imports, after the route came",
    "it keeps them no longer",
    "it keeps the route that comes",
    "it keeps the route, and a VRF imports later: the copy in the VPN table",
    "it keeps the route, and a VRF imports later: the copy in the VRF",
    "the route is asked again and is the same: nothing to select in the VPN table",
):
    TestBgpEvpnImportChanges.okfail("%s:" % what)
for wrong in (
    "one copy and no error",
    "a copy with other labels",
    "a copy of a route that is not valid",
    "a second copy, and it is in another place",
    "a copy without a route",
    "no copy of a route that is wanted",
    "the copy is back, and no error",
):
    TestBgpEvpnImportChanges.okfail("the audit: %s:" % wrong)
for what in (
    "the route is reaped before its copy: the copy names no route",
    "the route comes again meanwhile: one copy, of the new route",
):
    TestBgpEvpnImportChanges.okfail("%s:" % what)
for change in (
    "another import route target of the tenant",
    "the tenant's import route target back",
    "another import route target of the bridge domain",
    "the bridge domain's import route target back",
    "a commit that ends the imports of the tenant twice over",
    "a commit that brings them back",
    "the site of origin of a host",
    "the site of origin of another host",
    "no site of origin",
):
    for what in ("the copies", "one walk"):
        TestBgpEvpnImportChanges.okfail("%s: %s:" % (change, what))
for what in ("a host", "an ES route"):
    TestBgpEvpnImportChanges.okfail("%s in the table of another instance:" % what)
for what in ("no copies", "nothing is told or undone"):
    TestBgpEvpnImportChanges.okfail(
        "new routes without a way to the next hop: %s:" % what
    )
for what in ("each place has its copy", "none is made twice"):
    TestBgpEvpnImportChanges.okfail("the way is there: %s:" % what)
for first in (
    "a color",
    "a higher mobility sequence",
    "another metric to the next hop and an update",
    "another next hop",
    "all routes withdrawn",
    "the next hop lost",
    "the routes stale for long",
    "a second route target of a bridge domain",
    "no route target of a bridge domain",
    "an IP prefix route without encapsulation",
    "the segment local",
    "another import route target of the tenant",
    "the tenant takes no host routes",
    "another import route target of the EVPN instance",
    "no L3VNI",
    "another import route target of a bridge domain",
    "the site of origin of the hosts",
    "a VRF imports from the VPN",
    "that VRF gone from the kernel",
    "the VPN table keeps what is imported alone",
):
    TestBgpEvpnImportChanges.okfail("each event behind this one: %s:" % first)
TestBgpEvpnImportChanges.okfail("a long order of events:")
TestBgpEvpnImportChanges.okfail("the long order taken back:")
TestBgpEvpnImportChanges.okfail("the neighbor restarts:")
TestBgpEvpnImportChanges.okfail("its routes are back as they were:")
TestBgpEvpnImportChanges.okfail("no copy is left:")
for what in (
    "the default instance comes after the route, alone: the copy in the VPN table",
    "the default instance ends: the route stays, without a copy",
):
    TestBgpEvpnImportChanges.okfail("%s:" % what)
for event in (
    "the default instance comes after the route",
    "the route comes after the default instance",
):
    for what in ("the copy in the VPN table", "the copy in the VRF"):
        TestBgpEvpnImportChanges.okfail("%s: %s:" % (event, what))
TestBgpEvpnImportChanges.onesimple("end.")
