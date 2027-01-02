# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnNextHop(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_next_hop"


for device in ["own device", "svd", "svd, another VNI"]:
    for case in [
        "a route",
        "it is replaced",
        "three routes",
        "each is replaced",
        "two are gone",
        "another router MAC",
        "another router MAC, the entry has it",
        "another router MAC, a later look",
        "the last one is gone",
        "a second route has another router MAC",
        "the route with the other router MAC is gone",
        "it is back, the first one says the same again",
        "a second route has no router MAC",
        "the route with a router MAC is gone, one without stays",
        "the route with a router MAC is back",
        "it has none any more",
        "all of them are gone",
        "one path was down, it has another router MAC",
        "one path was down, it is gone",
        "the SVI was down",
        "the SVI was down, the route is replaced",
        "the SVI was down, the route is gone",
        "the VXLAN device was down",
        "the VXLAN device was down, the route is replaced",
        "the VXLAN device was down, the route is gone",
        "the VXLAN device is gone",
        "a new VXLAN device",
        "a new VXLAN device, the route is replaced",
        "a new VXLAN device, the route is gone",
        "a new VXLAN device, the route comes again",
        "a route from before the start",
        "a route from before the start is replaced",
        "a route from before the start is gone",
        "a route from before the start has another router MAC",
        "a sweep, the route is there",
        "a sweep, the route is replaced",
        "a sweep, the route is gone",
        "a route without a VXLAN device",
        "the VXLAN device came",
        "the VXLAN device came, the route is replaced",
        "the show has the paths of both routes",
        "the show has the device's paths",
        "the leaked route is left",
        "the leaked route is gone",
        "a segment is left",
        "the segment is gone",
        "a sweep, only a segment had named it",
        "a sweep, a route is told again and a segment is not",
        "a sweep, then the route is gone too",
        "a sweep, the route was told again and went before",
        "a sweep, a segment is told again",
        "a sweep, then the segment is gone",
        "a late route of the life before, the router MAC stays",
        "the late route is gone, the segment is left",
        "a route of the same life has another router MAC",
        "both of them are gone",
        "a static route resolves through a route of bgpd",
        "the static route is as it was",
        "beside a static route, another router MAC",
        "beside a static route, the route is gone",
        "the static route is gone",
        "the static route's way is gone",
        "a static route has lost its way",
        "a static route lost its way and is gone",
        "every sequence of four events",
        "a next hop read from the kernel",
        "read from the kernel, both devices were down",
        "both devices were down, a route names it",
        "both devices were down, the route is gone",
        "read from the kernel, a route without a router MAC names it",
        "named without a router MAC, the device was down",
        "named without a router MAC, the route is gone",
        "a sweep, no route has named it",
        "bgpd ended, the tenant's route keeps its next hop",
        "bgpd ended, then the tenant's route is gone",
        "the cases ran to their end",
    ]:
        # a device of its own has no next hops of a single device
        if device != "own device" or case != "the show has the device's paths":
            TestZebraEvpnNextHop.okfail("%s: %s" % (device, case))

for device in ["own device", "svd"]:
    for case in [
        "router MAC: the first next hop",
        "router MAC: the last one that comes is chosen",
        "router MAC: its mapped form is chosen, the same row",
        "router MAC: the IPv4 form leaves, no write",
        "router MAC: an IPv6 source has the mapped form",
        "router MAC: an IPv4 source has it as IPv4",
        "router MAC: the chosen one leaves, the other one is left",
        "router MAC: the last one leaves, the row goes",
        "router MAC: the first next hop",
        "router MAC: the last one that comes is chosen",
        "router MAC: its mapped form is chosen, the same row",
        "router MAC: the IPv4 form moves to another router MAC, no write",
        "router MAC: the chosen one leaves, the other one is left",
        "router MAC: the other router MAC goes",
        "router MAC: the last one leaves, the row goes",
        "router MAC: bgpd is there again",
        "the show of an L3VNI's next hop",
        "it frees what it made",
        *(
            ["the show of a single device's next hop", "it frees what it made"]
            if device == "svd"
            else []
        ),
        "router MAC: a late one of the life before is not chosen",
        "router MAC: the one of this life leaves, the late one is left",
        "router MAC: the late one leaves, the row goes",
        "router MAC: no source and no router MAC, nothing is written",
        "the cases of a router MAC ran to their end",
    ]:
        TestZebraEvpnNextHop.okfail("%s: %s" % (device, case))

for case in [
    "downstream VNI: an L3VNI from before an unread address keeps it",
    "downstream VNI: one bound after it has none",
    "downstream VNI: a new address reaches the first one",
    "downstream VNI: a new address reaches the second one",
    "downstream VNI: no address reaches the first one",
    "downstream VNI: no address reaches the second one",
    "the cases of a downstream VNI ran to their end",
]:
    TestZebraEvpnNextHop.okfail("svd: %s" % case)

for device in ["own device", "svd"]:
    for family in ["IPv4", "IPv6"]:
        for case in [
            "a sweep ends one that is not chosen",
            "then the chosen one leaves",
            "then the last one leaves",
            "a sweep ends the chosen one",
            "a sweep ends the last one",
            "a sweep ends a segment's, a route's is left",
            "then the device goes down",
            "then it is up again",
            "then the route's leaves",
            "a sweep in turns leaves",
            "one of two read from the kernel leaves",
            "the other one read from the kernel leaves",
        ]:
            TestZebraEvpnNextHop.okfail(
                "%s: router MAC, %s: %s" % (device, family, case)
            )
    TestZebraEvpnNextHop.okfail("%s: the cases of a sweep ran to their end" % device)

for device in ["own device", "svd"]:
    for family in ["IPv4", "IPv6", "mapped"]:
        for case in [
            "bgpd is gone",
            "a leaf is said again at once",
            "not before the words that wait",
            "a leaf goes",
            "a leaf goes, not of this group",
            "a leaf goes, three were there",
            "a leaf goes, no route is on the group",
            "a leaf goes, the group of a tenant without an L3VNI",
            "a leaf goes, bgpd holds the group",
            "a leaf is swept",
            "a leaf is swept, three were there",
            "a leaf is swept, not of this group",
            "the last leaf goes",
            "a leaf is back",
            "a leaf is back, no route is on the group",
            "all are swept",
        ]:
            TestZebraEvpnNextHop.okfail("%s: leaves, %s: %s" % (device, family, case))
    TestZebraEvpnNextHop.okfail("%s: the cases of a leaf ran to their end" % device)

for case in [
    "leaves, ending: a group is deleted while its route waits",
    "leaves, ending: a leaf goes while a deleted group is ending",
    "leaves, ending: the leaf is back",
    "leaves, ending: a group is said again behind its delete",
    "leaves, ending: a group without a route is deleted",
    "leaves, ending: the session ends while a route waits",
    "leaves, ending: the session ends while a group and its route wait",
    "leaves, ending: the session ends while a group waits, without a route",
    "leaves, ending: a leaf goes while the group of a session that ended is ending",
    "the cases of a group that ends ran to their end",
]:
    TestZebraEvpnNextHop.okfail("own device: %s" % case)

for case in [
    "told: a leaf less, the kernel has the group",
    "told: a leaf more, the route has them itself",
    "told: another leaf, the route has them itself",
    "told: the same leaves, the route has them itself",
    "told: a VRF takes the table",
    "told: the VRF of the table goes",
    "told: leaves, ending: the group of a table that moved is deleted",
    "told: the cases of a group that is told ran to their end",
]:
    TestZebraEvpnNextHop.okfail(case)

for device in ["own device", "svd"]:
    for case in [
        "a leaf that leaves, both are there",
        "a leaf that leaves, it is gone",
        "the cases of a leaf that leaves ran to their end",
    ]:
        TestZebraEvpnNextHop.okfail("%s: %s" % (device, case))

for device in ["own device", "svd"]:
    for case in [
        "leaves, used: a group in front of its leaves",
        "used, the route: a group in front of its leaves",
        "leaves, used: its first leaf",
        "used, the route: its first leaf",
        "leaves, used: a leaf without a router MAC",
        "leaves, used: the leaf's router MAC",
        "used, a look without a change makes no other group",
        "leaves, used: the L3VNI is down",
        "used, the route: the L3VNI is down",
        "leaves, used: it is up, a leaf went meanwhile",
        "used, the route: it is up, a leaf went meanwhile",
        "used, the route: the last leaf goes",
        "used, the route: another leaf is there",
        "leaves, used: a leaf of a group that nobody has",
        "used, the group ends when it would have",
        "leaves, used: the tenant went and is back",
        "leaves, used: bgpd says a leaf to the tenant that is back",
        "the cases of a group in use ran to their end",
    ]:
        TestZebraEvpnNextHop.okfail("%s: %s" % (device, case))

for device in ["own device", "svd"]:
    for case in [
        "exchange, a leaf goes from the members",
        "exchange, then its hold ends",
        "exchange, it is back among the members",
        "exchange, then it is held",
        "exchange, a leaf's hold ends",
        "exchange, then it goes from the members",
        "exchange, a leaf is held",
        "exchange, then it is among the members",
        "exchange, the same members",
        "exchange, members that cannot be used",
        "used, the route: members that cannot be used",
        "used, the route: members that cannot be used, the last group",
        "exchange, members that can be used again",
        "used, the route: members that can be used again",
        "used, the route: members that can be used again, the last group",
        "exchange, both leaves go",
        "exchange, each has another leaf again",
        "used, the route: another leaf by the members",
        "used, the route: another leaf by its hold",
        "exchange, devices looked for",
        "the cases of what an exchange costs ran to their end",
    ]:
        TestZebraEvpnNextHop.okfail("%s: %s" % (device, case))

for device in ["own device", "svd"]:
    for case in [
        "exchange, the entry behind any two events",
        "exchange, the references behind any two events",
        "the cases of two events ran to their end",
    ]:
        TestZebraEvpnNextHop.okfail("%s: %s" % (device, case))

for device in ["own device", "svd"]:
    for case in [
        "router MAC: a sweep, two forms: a route's next hop",
        "router MAC: a sweep, two forms: another route's, mapped",
        "router MAC, two forms: a segment has the same as IPv4",
        "router MAC, two forms: the sweep ends the segment's, the first is chosen",
        "router MAC: a sweep, two forms: the mapped one leaves, the row stays",
        "router MAC: a sweep, two forms: the last one leaves",
        "the cases of two forms ran to their end",
    ]:
        TestZebraEvpnNextHop.okfail("%s: %s" % (device, case))

for device in ["own device", "svd"]:
    for case in [
        "router MAC: no VLAN: a route's next hop",
        "router MAC: no VLAN: its row goes from the old one",
        "router MAC: no VLAN: it leaves",
        "the cases of no VLAN ran to their end",
    ]:
        TestZebraEvpnNextHop.okfail("%s: %s" % (device, case))

for device in ["own device", "svd"]:
    for family in ["IPv4", "IPv6", "mapped IPv4"]:
        for case in [
            "no route names it",
            "a route has the first",
            "then it is withdrawn",
            "the device was down, no route has the second",
            "the device was down, a route has the second",
            "then that is withdrawn too",
            "the first has another router MAC",
            "the first is named with another router MAC",
            "the first leaves, no route had it",
            "then the second",
            "the row goes to one that a route has",
            "the device was down, no route has any",
            "the device was down, a route has the first",
            "a second route has the first",
        ]:
            TestZebraEvpnNextHop.okfail(
                "%s: from the kernel, %s: %s" % (device, family, case)
            )
    for family in ["IPv4", "IPv6", "mapped IPv4"]:
        for case in [
            "two next hops",
            "a route has the first",
            "then it is withdrawn",
            "one ended and one moved, a row of nobody",
            "a second route without a router MAC",
            "then both are withdrawn",
            "the router MAC comes with the second route",
        ]:
            TestZebraEvpnNextHop.okfail(
                "%s: from the kernel, %s, no row: %s" % (device, family, case)
            )
    TestZebraEvpnNextHop.okfail("%s: the cases of a read ran to their end" % device)

for device in ["own device", "svd"]:
    for family in ["IPv4", "IPv6", "mapped IPv4"]:
        for case in [
            "a route's router MAC is written",
            "a route, then up",
            "a second next hop takes the row",
            "a second next hop, then up",
            "a second next hop, both are withdrawn",
            "both are withdrawn, then up",
            "another router MAC",
            "another router MAC, then up",
            "another router MAC, withdrawn",
        ]:
            TestZebraEvpnNextHop.okfail(
                "%s: while down, %s: %s" % (device, family, case)
            )
    TestZebraEvpnNextHop.okfail("%s: the cases of a down ran to their end" % device)

for case in [
    "a route of the first",
    "a route of the second too",
    "the first one's is gone",
    "the second one's is gone too",
    "both were down",
    "both were down, the first one's is gone",
    "both were down, the second one's is gone too",
    "each has a router MAC of its own",
    "a router MAC of its own, the first was down",
    "the show has both",
    "the second one's router MAC changes",
    "a router MAC of its own, the second one's is gone",
    "the first tenant has no device",
    "the first tenant is on the second device",
    "the first tenant has left the second device",
    "the first tenant is back",
    "the first tenant is back, its route is gone",
    "one device, a route of the first, which is down",
    "one device, a route of the second too",
    "one device, another router MAC while down",
    "one device, the second one's changes too",
    "one device, the second one's is gone",
    "one device, the first is up",
    "one device, the first one's is gone too",
    "one device, a router MAC of the first alone, the show",
    "one device, a router MAC each, the second one comes",
    "one device, a router MAC each, the show",
    "one device, a router MAC each, the show of the second one",
    "one device, a router MAC each, the log",
    "one device, a router MAC each, the second one's is gone",
    "one device, a router MAC each, the first one's is gone",
    "one device, a router MAC each, the first one is back",
    "one device, a router MAC each, the first is down",
    "one device, a router MAC each, the first is down, the show",
    "one device, a router MAC each, the first is up",
    "one device, a router MAC each, the second is down",
    "one device, a router MAC each, the second is up",
    "one device, a router MAC each, the first names none",
    "one device, a router MAC each, both are gone",
    "one device, a router MAC each, each conflict is said once",
    "the cases ran to their end",
]:
    TestZebraEvpnNextHop.okfail("two devices: %s" % case)

for device in ["own device", "svd"]:
    for case in [
        "a route of a table",
        "a VRF with its table comes",
        "a VRF with its table came, the route is gone",
        "the VRF with its table goes",
        "the VRF with its table went, the route is replaced",
        "the VRF with its table went, the route is gone",
        "a VRF with its table came while down",
        "the VRF with its table went while down",
        "came and went while down, the route is gone",
        "the cases of a table ran to their end",
    ]:
        TestZebraEvpnNextHop.okfail("%s: %s" % (device, case))

for case in [
    "a leaked route, each tenant has a device",
    "a leaked route, the tenant it names is down",
    "a leaked route, the tenant it names is up again",
    "the tenant's own route",
    "the VXLAN device changed its own VRF",
    "the cases of a leaked route ran to their end",
    "a VRF that nobody declares",
    "its entry has no L3VNI",
    "the route that was there first holds the VTEP",
    "a route leaked out of it",
    "its device is down",
    "its device is down, the leaked route",
    "its device is down, the VTEP is on none",
    "its device is up again",
    "its device is up again, the VTEP is there",
    "two devices and no endpoint",
    "the first device goes",
    "the first device goes, the VTEP is on the other one",
    "its VRF goes",
    "its VRF goes, the leaked route",
    "its VRF is back, the leaked route",
    "its VRF is back, the leaked route holds the VTEP",
    "its entry goes",
    "its entry goes, the VTEP too",
    "the cases of a tenant without an L3VNI ran to their end",
    "a tenant that is to get an L3VNI",
    "it has an L3VNI, the next hop does not know",
    "it has an L3VNI, nobody holds the VTEP",
    "the next hop names the L3VNI",
    "the L3VNI holds the VTEP",
    "the L3VNI is taken away, the next hop names it",
    "the L3VNI is taken away, the VTEP goes",
    "the next hop names none",
    "the tenant holds the VTEP itself",
    "the cases of a tenant that gets an L3VNI ran to their end",
    "a tenant without an L3VNI",
    "the VRF of a tenant without an L3VNI goes",
    "the VRF of a tenant without an L3VNI is back",
    "the cases of a VRF that goes ran to their end",
    "a table of BLUE's",
    "a VRF without an L3VNI takes the table",
    "a route that comes behind it",
    "the table of BLUE",
    "the VRF of the table goes, nothing is written in front of the decision",
    "the VRF of the table goes, the default one has it",
    "the cases of a table that moves ran to their end",
    "the VRF of the table has no device",
    "the default VRF has the table and lends its device",
    "the cases of a table that is given back ran to their end",
    "the tenant's SVI",
    "the tenant's SVI is down",
    "a device comes that the route does not wait for",
    "and another next hop of the route waits for a device",
    "the tenant has another SVI",
    "the SVI ends, its routes are asked for at once",
    "the cases of an SVI that is replaced ran to their end",
    "the L3VNI that the route names",
    "the L3VNI that the route names goes",
    "the tenant has an L3VNI that the route does not name",
    "it goes without having been up",
    "the cases of an L3VNI that goes ran to their end",
    "the L3VNI of a downstream VNI",
    "the L3VNI of a downstream VNI goes",
    "the cases of a lender that goes ran to their end",
    "IPv4 next hop with a label and without a name",
    "IPv6 next hop with a label and without a name",
    "IPv4 next hop with a name",
    "IPv6 next hop with a name",
    "IPv4 next hop with a name and not of EVPN",
    "IPv6 next hop with a name and not of EVPN",
    "IPv4 next hop not of EVPN, with a VNI as its label",
    "IPv6 next hop not of EVPN, with a VNI as its label",
    "the reason is said once for the client",
    "the cases of a next hop without a name ran to their end",
]:
    TestZebraEvpnNextHop.okfail("way out: %s" % case)

for device in ["own device", "svd"]:
    for case in [
        "a route from before its L3VNI",
        "it is replaced behind its L3VNI",
        "the tenant has no L3VNI",
        "the tenant has its L3VNI again",
        "a route of the VNI before",
        "the cases of a tenant that is back ran to their end",
    ]:
        TestZebraEvpnNextHop.okfail("%s: %s" % (device, case))

for device in ["own device", "svd"]:
    for case in [
        "a segment's next hop",
        "a segment's next hop, the tenant goes and is back",
        "a segment's next hop that waited over it",
        "a segment's next hop, said behind it",
        "a segment's next hop, withdrawn in front of it",
        "the cases of a segment's tenant ran to their end",
    ]:
        TestZebraEvpnNextHop.okfail("%s: %s" % (device, case))

for device in ["own device", "svd"]:
    for family in ["IPv4", "IPv6"]:
        for sayer in ["of the session", "of one that ended", "of none"]:
            for case in [
                "on the leaf that withdraws it",
                "on another leaf",
                "on the leaf that withdraws it and another one",
                "on that leaf in another tenant",
                "on that leaf by another VNI",
                "on that leaf by the VNI of another tenant",
                "on that leaf by the other VNI it names",
                "on that leaf with another router MAC",
                "on that leaf with a weight",
                "with no leaf named",
            ]:
                TestZebraEvpnNextHop.okfail(
                    "%s: %s host route %s, %s" % (device, family, sayer, case)
                )
    TestZebraEvpnNextHop.okfail(
        "%s: the cases of a withdrawn host ran to their end" % device
    )
