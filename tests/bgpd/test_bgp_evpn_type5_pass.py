# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnType5Pass(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_type5_pass"


# the cases of test_bgp_evpn_type5_pass.c, in the order it runs them
MODES = ["best path", "gateway IP"]
AT_ONCE = [
    "the end of the L3VNI takes every route",
    "an export that goes off takes every route",
    "a new RD leaves no route under the old one",
]
IN_A_HOLD = [
    "in a hold a path that goes takes its route along",
    "in a hold a route without a path goes with what published it",
    "a route without a path comes with the release",
    "a map that denies for a moment of a hold takes no route",
]
RELEASE = [
    "two paths that came in a hold: the selected one, or both",
    "the selected path moved in a hold: the new one, or both",
    "a path kept as history has no route at the release",
    "a path that came in a hold that turned the export off has none",
    "a map that denies, set in a hold: the route goes at the release",
]
EVENTS = [
    "a path comes",
    "a path changes",
    "a path goes",
    "a path goes and is back",
    "another path of the prefix comes",
    "another path of the prefix changes",
    "another path of the prefix goes",
    "the next hop of a path has another metric",
    "the metric of another prefix changes",
    "the metric of another prefix matches",
    "a path of another prefix goes",
    "a path is damped",
    "the dampening lets go",
    "a path announces its prefix as unreachable",
    "a summary alone",
    "a summary alone where the metrics match",
    "a summary with a suppress map",
    "the summary goes",
    "the L3VNI ends",
    "the L3VNI is there",
    "a new RD",
    "the first RD",
    "the export off",
    "the export in best path mode",
    "the export with the gateway IP",
    "an export map that sets the metric",
    "an export map that denies",
    "an export map that denies what has no metric",
    "an export map that sets the metric of the next hop",
    "an export map that sets the gateway IP",
    "the export map edited",
    "no export map",
    "imports of EVPN skipped",
    "imports of EVPN not skipped",
    "default-originate",
    "no default-originate",
    "a prefix of zebra",
    "no prefix of zebra",
    "another export route target",
    "another primary IP",
    "the domain moves",
    "the domain is back",
    "domain ids of D-PATH",
    "another domain id for RED",
    "another domain id for BLUE",
    "no domain ids",
    "the route of the leaf was in RED before",
    "the route of the leaf was in BLUE before",
    "the route of the leaf was in no other tenant",
]

CHECKS = []
for mode in MODES:
    CHECKS += [
        "%s: %s %s" % (mode, when, what)
        for when in ("while the queue waits", "in a hold")
        for what in AT_ONCE
    ]
    CHECKS += ["%s: %s" % (mode, what) for what in IN_A_HOLD]
CHECKS += [
    "%s: %s" % (mode, what)
    for mode in MODES
    for what in (
        "the export map decides over a route without a path",
        "the release of a start makes the route that the map gives",
        "the release of a start makes no route that the map denies",
    )
]
CHECKS += [
    "routes without a path: %s%s" % (setting, when)
    for setting in (
        "another export route target",
        "another primary IP",
        "another primary MAC",
        "another router MAC",
        "no primary IP and MAC",
        "the primary IP and MAC again",
    )
    for when in ("", ", in a hold")
] + [
    "a prefix of two bridge domains: the audit counts its route once",
    "a prefix of two bridge domains: the last one takes the route along",
]
CHECKS += ["%s: %s" % (mode, what) for mode in MODES for what in RELEASE]
CHECKS += [
    "gateway IP, deferred: a path has its route at once, and none once it goes",
    "best path, deferred: the route comes with the end of the deferral",
    "gateway IP, deferred: another prefix's metric starts and ends the suppression",
    "gateway IP, deferred: the neighbor of a suppressed path is cleared",
]
CHECKS += [
    "gateway IP, deferred in both tenants: %s" % what
    for what in (
        "a network comes",
        "a path changes",
        "a redistributed route comes",
        "a network changes",
        "another path of the prefix changes",
        "a redistributed route changes",
        "a path goes",
        "a network goes",
        "a path comes",
        "a redistributed route goes",
        "another path of the prefix goes",
        "a path beside the summary comes",
        "a summary comes",
        "the origin of the summary changes",
        "the summary goes",
        "dampening comes",
        "a path goes and dampening keeps it",
        "a path that dampening kept is back",
        "the deferral ends",
    )
]
CHECKS += [
    "another PE's path defers the route: one is live after each new RD",
    "another PE's path defers the route: none is live once the path goes",
    "another PE's path defers the route: the end of it",
]
CHECKS += ["%s: a host moves behind a leak" % mode for mode in MODES]
CHECKS += ["gateway IP: a route becomes static behind a leak"]
CHECKS += [
    "%s: %s" % (mode, what)
    for mode in MODES
    for what in (
        "a route in VPN form is announced again",
        "a route in VPN form is held back by disable",
        "a new route in VPN form is held back by disable",
        "a route in VPN form is announced again behind disable",
        "a route in VPN form goes",
    )
]
CHECKS += [
    "%s: the tenant ends in one commit with every kind of route" % mode
    for mode in MODES
]
CHECKS += [
    "%s: a commit moves the domain and back%s" % (mode, deferred)
    for mode in MODES
    for deferred in ("", ", paths deferred")
]
CHECKS += [
    "%s: a route gives up the %s that its source came with" % (mode, what)
    for what in ("gateway IP", "router MAC")
    for mode in MODES
]
CHECKS += [
    "%s: %s of a source is not told" % (mode, what)
    for mode in MODES
    for what in (
        "the link of the next hop",
        "the link-local next hop",
        "which of its two next hops is used",
        "the next hop",
        "the kind of next hop",
        "the distance",
        "the table of zebra",
        "the label index",
    )
]
CHECKS += [
    "%s: %s" % (mode, what)
    for mode in MODES
    for what in (
        "the metric of a next hop makes no route again",
        "a map that reads the metric of the next hop is asked again",
        "a setting changes while the path is gone for a moment",
    )
]
CHECKS += [
    "gateway IP: the mode before the L3VNI, each path has its number",
    "gateway IP: the mode behind the L3VNI, each path has its number",
    "default-originate and a default route of a neighbor in both modes",
    "gateway IP: a reaped route that is still held is not taken back",
    "gateway IP: a walk writes a route again that has another label",
    "gateway IP: the reason for none waits for the route to be made again",
    "gateway IP: the reason for none is the next hop that the export map gave",
    "gateway IP, deferred: the metric of a next hop makes no route again",
    "gateway IP, deferred: the metric of a next hop",
    "gateway IP, deferred: a map reads each new metric of the next hop",
    "gateway IP, deferred: a change of one path makes no route of another again",
    "gateway IP, deferred: an event that names no path asks for each",
    "gateway IP, deferred: two paths that changed",
]
CHECKS += [
    "%s%s%s: %s" % (mode, deferred, between, event)
    for mode in MODES
    for deferred in ("", ", deferred")
    for between in ("", ", the queue waiting", ", in one hold")
    for event in EVENTS
]
CHECKS += ["random sequences", "the EVPN instance ends with its tenants"]

for check in CHECKS:
    TestBgpEvpnType5Pass.okfail(check)
