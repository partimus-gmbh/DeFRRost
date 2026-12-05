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
    "import-from-instance",
]
BASE_ENTRIES = ["rd-as2", "rd-ipv4", "rd-as4", "install-interface"]
SCALARS = [
    "ipv4-unicast/vpn-leaking/export-to-vpn",
    "ipv6-unicast/vpn-leaking/import-from-vpn",
    "ipv4-vpn/retain-all-vpn-routes",
    "ipv6-vpn/retain-all-vpn-routes",
    "ipv4-flowspec/install-interface",
    "ipv6-flowspec/install-interface",
    "link-state/distribute-fabric-topology/enabled",
]
# the leaves bgpd builds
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
for entry in BASE_ENTRIES:
    CASES.append("walk: a bare %s entry of the base instance" % entry)
for scalar in SCALARS:
    CASES.append("walk: a leaf of %s" % scalar)
CASES += [
    "walk: the default value written itself",
    "walk: a network of the base instance, by its entry",
    "walk: a leaf of a view",
    "walk: a network of the BGP of a tenant",
    "walk: a redistribution of the BGP of a tenant",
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
    CASES.append(
        "built: %s taken in the base instance and a view, not built in a tenant" % leaf
    )
CASES += [
    "rule: dampening suppress-threshold below reuse-threshold",
    "rule: dampening suppress below reuse also while not enabled",
    "rule: dampening suppress below reuse in a view",
    "rule: dampening suppress-threshold equal to reuse-threshold",
    "rule: dampening with the thresholds unset",
]

for case in CASES:
    TestBgpModelAfRules.okfail(case)
