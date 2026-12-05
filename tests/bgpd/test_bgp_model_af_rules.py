# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelAfRules(frrtest.TestMultiOut):
    program = "./test_bgp_model_af_rules"


# the lists of every instance, then of the base instance only
ENTRIES = [
    "network",
    "aggregate",
    "redistribute",
    "redistribute-ospf-instance",
    "redistribute-table",
    "redistribute-table-direct",
    "distance-by-source",
]
BASE_ENTRIES = ["rd-as2", "rd-ipv4", "rd-as4", "install-interface"]
SCALARS = [
    # the leaking and retain-all-vpn-routes are built
    "ipv4-unicast/srv6-sid-export/behavior-dt46",
    "ipv6-unicast/vpn-leaking/export-srv6-sid",
    "ipv4-flowspec/install-interface",
    "ipv6-flowspec/install-interface",
    "link-state/distribute-fabric-topology/enabled",
]
# the leaves and lists bgpd builds
BUILT = [
    "maximum-paths/ebgp",
    "maximum-paths/ibgp",
    "maximum-paths/ibgp-equal-cluster-length",
    "dampening/enabled",
    "dampening/half-life",
    "dampening/reuse-threshold",
    "dampening/suppress-threshold",
    "dampening/max-suppress-time",
    "distance/external",
    "distance/internal",
    "distance/local",
    "unreachable-prefix-announcement/originate-for-all-prefixes",
    "unreachable-prefix-announcement/maximum-routes",
    "unreachable-prefix-announcement/drop",
    "prefer-global-next-hop",
    "network",
    "network/label-index",
    "network/backdoor",
    "aggregate",
    "aggregate/as-set",
    "aggregate/summary-only",
    "aggregate/origin",
    "aggregate/matching-med-only",
    "aggregate/unreachable-prefix-announcement/enabled",
    "aggregate/unreachable-prefix-announcement/drop",
    "aggregate/unreachable-prefix-announcement/maximum-routes",
    "redistribute",
    "redistribute/metric",
    "redistribute-ospf-instance",
    "redistribute-ospf-instance/metric",
    "redistribute-table",
    "redistribute-table/metric",
    "redistribute-table-direct",
    "redistribute-table-direct/metric",
    "distance-by-source",
    "distance-by-source/distance",
    "network/rd-as2",
    "network/rd-as2/label",
    "network/rd-ipv4",
    "network/rd-ipv4/label",
    "network/rd-as4",
    "network/rd-as4/label",
    "vpn-leaking/export-to-vpn",
    "vpn-leaking/import-from-vpn",
    "vpn-leaking/export-route-distinguisher/as2/administrator",
    "vpn-leaking/export-route-distinguisher/as2/assigned-number",
    "vpn-leaking/export-route-distinguisher/ipv4/administrator",
    "vpn-leaking/export-route-distinguisher/ipv4/assigned-number",
    "vpn-leaking/export-route-distinguisher/as4/administrator",
    "vpn-leaking/export-route-distinguisher/as4/assigned-number",
    "vpn-leaking/export-route-target/as2",
    "vpn-leaking/export-route-target/ipv4",
    "vpn-leaking/export-route-target/as4",
    "vpn-leaking/import-route-target/as2",
    "vpn-leaking/import-route-target/ipv4",
    "vpn-leaking/import-route-target/as4",
    "vpn-leaking/export-next-hop",
    "vpn-leaking/export-label",
    "vpn-leaking/export-label-allocation",
    "retain-all-vpn-routes",
    "vpn-leaking/import-from-instance",
]

CASES = [
    "table: the families of each kind of instance are the ones of the enum",
    "table: every node below a family of each kind of instance is in exactly one table",
    "table: every row names a list or a leaf in each family and kind it is for",
    "yang: prefer-global-next-hop in IPv6 unicast and multicast only",
    "walk: every family of the base instance empty, with its defaults",
    "walk: every family of a view empty",
    "walk: every family of the BGP of a tenant empty",
]
for entry in ENTRIES:
    CASES.append("walk: a bare %s entry of the base instance" % entry)
    CASES.append("walk: a bare %s entry of a view" % entry)
    CASES.append("walk: a bare %s entry of a tenant" % entry)
for entry in BASE_ENTRIES:
    CASES.append("walk: a bare %s entry of the base instance" % entry)
for scalar in SCALARS:
    CASES.append("walk: a leaf of %s" % scalar)
CASES += [
    "walk: the default value written itself",
    "walk: a network of the base instance with backdoor",
    "walk: a leaf of a view",
    "walk: a network of the BGP of a tenant",
    "walk: a redistribution of the BGP of a tenant",
    "walk: a leaf of vpn-leaking of the BGP of a tenant",
    "walk: maximum-paths in IPv4 multicast is not of the family",
    "walk: dampening in IPv4 labeled unicast is not of the family",
    "walk: distance in IPv6 VPN is not of the family",
    "walk: an aggregate in IPv6 multicast is not of the family",
    "walk: redistribute-table in IPv6 is not of the family",
    "walk: the first family of the tree is the one refused",
    "libyang: a prefix key is stored with its host bits zeroed",
    "libyang: two spellings of one prefix are one key, the tree is refused",
    "walk: a network with host bits is refused by the zeroed prefix",
    "built: every row of the built table has its case",
]
for leaf in BUILT:
    CASES.append("built: %s taken in each kind of instance of its row" % leaf)
CASES += [
    "rule: dampening suppress-threshold below reuse-threshold",
    "rule: dampening suppress below reuse also while not enabled",
    "rule: dampening suppress below reuse in a view",
    "rule: dampening suppress-threshold equal to reuse-threshold",
    "rule: dampening with the thresholds unset",
    "rule: an IPv6 network in IPv4 unicast",
    "rule: an IPv4 aggregate in IPv6 labeled unicast",
    "rule: an IPv6 distance-by-source in IPv4 multicast",
    "rule: an IPv6 prefix in an rd list of IPv4 VPN",
    "rule: an IPv6 link-local network",
    "rule: an IPv6 link-local network of IPv6 VPN",
    "rule: an aggregate of a link-local prefix, as classic",
    "rule: an aggregate of an IPv4 host route",
    "rule: an aggregate of an IPv6 host route in a view",
    "rule: an aggregate one bit shorter than a host route",
    "rule: an IPv4 aggregate of length 4",
    "rule: an IPv6 aggregate of length 16 in a view",
    "rule: table-direct of the main table",
    "rule: table-direct of the local table in IPv6",
    "rule: table-direct of table 253",
    "rule: eigrp in IPv6 is not of the family",
    "rule: eigrp in IPv4",
    "rule: label-index 0",
    "rule: label-index 1",
]
CASES += [
    "labeled unicast: labeled unicast alone is not of a view and a tenant, every family of the base",
    "labeled unicast: every node built in labeled unicast of the base is not of the family in a "
    "view and a tenant",
    "labeled unicast: a network of IPv4 labeled unicast in a view",
    "labeled unicast: maximum-paths of IPv6 labeled unicast in a view",
    "labeled unicast: an aggregate of IPv6 labeled unicast in a tenant",
    "labeled unicast: a network of IPv4 labeled unicast in the base instance",
    "labeled unicast: a network of IPv4 multicast in a view",
    "tenant: an l3vpn without BGP",
    "tenant: an l3vpn with an empty BGP",
    "tenant: the base instance beside an l3vpn without BGP",
    "tenant: a tenant's family is refused by its table before its other leaves",
]
CASES += [
    "tenant instance: a tenant with only autonomous-system",
    "tenant instance: a tenant leaf written itself with its default value",
    "tenant instance: a tenant without an AS takes the base instance's",
    "tenant instance: a tenant without an AS and no base instance",
    "tenant instance: a tenant without an AS beside a base instance without one",
    "tenant neighbor: a neighbor of a tenant is built",
    "tenant neighbor: a peer-group of a tenant is built",
    "tenant instance: router-id 0.0.0.0 of a tenant",
    "tenant instance: a wait of a tenant above the delay it takes from all instances",
    "tenant instance: a wait of a tenant below the delay it takes from all instances",
    "tenant instance: an l3vpn named base, without BGP",
    "tenant instance: an l3vpn named base, with BGP and a VRF of another name",
    "tenant instance: a VRF named base",
    "tenant instance: the VRF of a tenant is the default VRF by its vrf leaf",
    "tenant instance: the VRF of a tenant is the default VRF by its name",
    "tenant instance: an l3vpn without BGP on the default VRF is no tenant",
    "tenant instance: a VRF named core where the default VRF is called default",
]
CASES += [
    "tenant family: dampening suppress below reuse in a tenant",
    "tenant family: an aggregate of an IPv4 host route in a tenant",
    "tenant family: an IPv6 link-local network in a tenant",
    "tenant family: table-direct of the main table in a tenant",
    "tenant family: eigrp in IPv6 of a tenant",
    "tenant family: export-srv6-sid of a tenant is not built",
    "tenant family: a family of a tenant without an AS, taken by its table, then the rule of its AS",
    "tenant family: a tenant without an AS of its own redistributes with the base instance's",
]

for case in CASES:
    TestBgpModelAfRules.okfail(case)
