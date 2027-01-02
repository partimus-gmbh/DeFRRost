# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRoutemapClauses(frrtest.TestMultiOut):
    program = "./test_bgp_routemap_clauses"


CASES = [
    "bgpd: every row of bgpd has its rule and hook, no other row has its hook",
    "bgpd: every rule bgpd installs is the rule of a row of bgpd",
    "bgpd: every set clause that names an object declares its dependency in its rule",
    "bgpd: a declared dependency is the object the value names, of the row's kind",
    "bgpd: every match that names an object registers it under the event of its kind",
    "bgpd: the operands of every such match are found in the tree",
    "bgpd: match rpki without its rule is refused in VALIDATE, taken once the rule "
    "is installed",
    "bgpd: match script is refused in VALIDATE exactly where scripting is not built",
    "bgpd: two clauses that install one rule are refused in one entry, each alone is taken",
    "bgpd: a required boolean operand is refused at false and taken at true",
    "bgpd: set evpn gateway-ip allocates nothing for a route it skips",
    "bgpd: set evpn gateway-ip acts on a prefix that is exported to EVPN",
    "bgpd: set evpn gateway-ip leaves a unicast route that comes from EVPN",
    "bgpd: set evpn gateway-ip frees the overlay index of the attribute's own it replaces",
    "bgpd: set evpn gateway-ip leaves an interned overlay index to its holders",
    "bgpd: set evpn gateway-ip takes the router MAC from a route, IPv4",
    "bgpd: set evpn gateway-ip leaves no list of communities behind, IPv4",
    "bgpd: a router MAC that the map sets behind the gateway IP stays, IPv4",
    "bgpd: a gateway IP of zero leaves the router MAC to the route, IPv4",
    "bgpd: set evpn gateway-ip takes the router MAC from a route, IPv6",
    "bgpd: set evpn gateway-ip leaves no list of communities behind, IPv6",
    "bgpd: a router MAC that the map sets behind the gateway IP stays, IPv6",
    "bgpd: a gateway IP of zero leaves the router MAC to the route, IPv6",
    "bgpd: match evpn l2vni 20: the routes with the field",
    "bgpd: match evpn l2vni 10: the routes with the field",
    "bgpd: match evpn l3vni 10: the routes with the field",
    "bgpd: match evpn l3vni 20: the routes with the field",
    "bgpd: match evpn l3vni 0: the routes with the field",
    "bgpd: match evpn rt2-mpls-label1 20: the routes with the field",
    "bgpd: match evpn rt2-mpls-label1 10: the routes with the field",
    "bgpd: match evpn rt2-mpls-label2 10: the routes with the field",
    "bgpd: match evpn rt2-mpls-label2 20: the routes with the field",
    "bgpd: match evpn rt2-mpls-label2 0: the routes with the field",
    "bgpd: match evpn rt5-mpls-label 10: the routes with the field",
    "bgpd: match evpn rt5-mpls-label 20: the routes with the field",
    "bgpd: match evpn rt2-mpls-label1 321: the routes with the field",
    "bgpd: match evpn l2vni: a value that is no label field is refused",
    "bgpd: set evpn l2vni 120: the field of the routes with it",
    "bgpd: set evpn l3vni 110: the field of the routes with it",
    "bgpd: set evpn l3vni 110: the field of the routes with it (type 5)",
    "bgpd: set evpn rt2-mpls-label1 121: the field of the routes with it",
    "bgpd: set evpn rt2-mpls-label2 111: the field of the routes with it",
    "bgpd: set evpn rt2-mpls-label2 0: the field of the routes with it",
    "bgpd: set evpn rt2-mpls-label2 none: the field of the routes with it",
    "bgpd: set evpn rt5-mpls-label 112: the field of the routes with it",
    "bgpd: set evpn rt2-mpls-label1 1048575: the field of the routes with it",
    "bgpd: set evpn rt2-mpls-label1 1048583: the field of the routes with it",
    "bgpd: set evpn rt2-mpls-label2 16777215: the field of the routes with it",
    "bgpd: set evpn l2vni: a value that is no label field is refused",
    "bgpd: set evpn labels: nothing on a route without the fields",
    "bgpd: match evpn l2vni before rt2-mpls-label1 tells VXLAN from MPLS",
    "bgpd: every rule says what it reads beside the route",
    "bgpd: a VPN policy's map is found to read what a rule of it reads",
    "bgpd: no map and an empty map read nothing",
    "bgpd: a map that calls another reads everything",
    "bgpd: a match of the other family is false, one with an empty list too",
    "bgpd: match any of a community list is false without a community",
    "bgpd: match vpn dataplane is false on a unicast route",
    "bgpd: match evpn vni is false on a route outside of EVPN",
    "bgpd: match evpn vni ignores an EVPN route without a VNI",
    "bgpd: an entry with evpn vni does not take a route outside of EVPN",
    "bgpd: entries with evpn vni alone skip a type 3 route",
    "bgpd: match alias is false for the text of a community without an alias",
    "bgpd: match alias takes the alias of a community",
    "bgpd: match alias is false for the text of a community that has an alias",
    "bgpd: a route distinguisher with its type in front is read whole",
    "bgpd: a route distinguisher that does not fit its type is refused",
    "bgpd: a text that is no route distinguisher is refused",
    "bgpd: a route distinguisher of type 0 with a number out of its range is refused",
    "bgpd: a route distinguisher of type 1 with a number out of its range is refused",
    "bgpd: a route distinguisher of type 2 with a number out of its range is refused",
    "bgpd: a commit with a route distinguisher that bgpd cannot read is refused",
]

for case in CASES:
    TestBgpRoutemapClauses.okfail(case)
