# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelPolicyRefs(frrtest.TestMultiOut):
    program = "./test_bgp_model_policy_refs"


CASES = [
    "bindings: every leaf of frr-bgp that names a route-map has a row of the table",
    "refs: the community-list an import map names does not exist",
    "refs: the community-list an import map names exists",
    "refs: another community-list than the one named exists",
    "refs: an IPv6 prefix-list named by match ip address prefix-list",
    "refs: an IPv4 access-list named by match ip address prefix-list",
    "refs: the IPv4 prefix-list named by match ip address prefix-list",
    "refs: a map no binding names may name a list that does not exist",
    "refs: the same map bound is checked",
    "refs: the import map of a group",
    "refs: the import map of a neighbor of a view",
    "refs: the import map of a neighbor of a tenant",
    "calls: M calls M2, M2 calls M",
    "calls: M calls itself",
    "calls: M calls M2, which does not exist",
    "calls: two paths to one map, no cycle",
    "calls: the list of a called map does not exist",
    "calls: a chain of as many calls as a route-map applies",
    "calls: a chain of one call more",
    "sets: an OSPF set in a map an import map calls",
    "sets: a BGP set in a map an import map calls",
    "sets: a set in an allow-own-as map",
    "sets: a match alone in an allow-own-as map",
    "sets: a local-preference set in a RIB map",
    "rows: every clause of the two modules that names a list is taken with its list",
    "rows: every clause of the two modules that names a list is refused without it",
    "delete: the community-list a bound map names",
    "delete: the prefix-list only a map no binding names names",
    "delete: a commit of policy objects alone runs the references alone",
    "delete: the prefix-list a bound map names",
    "edit: an entry of a bound map that calls the map",
    "built: the import map of a neighbor in each family of unicast, multicast and labeled unicast",
    "built: the import map of a group, inherited by its member",
    "built: the import map of a member over its group's",
    "built: the import map of a neighbor of a view",
    "built: the import map of a neighbor of a tenant",
    "built: the export map of a neighbor in each family of unicast, multicast and labeled unicast",
    "built: the export map of a group, inherited by its member",
    "built: the export map of a member over its group's",
    "built: the export map of a neighbor of a view",
    "built: the export map of a neighbor of a tenant",
    "built: the conditional advertisement of a neighbor is not",
    "schema: all-instances has no route-map-change-delay",
]

for case in CASES:
    TestBgpModelPolicyRefs.okfail(case)
