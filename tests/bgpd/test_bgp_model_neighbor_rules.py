# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelNeighborRules(frrtest.TestMultiOut):
    program = "./test_bgp_model_neighbor_rules"


CASES = [
    "layers: a member has its group and neighbor-defaults",
    "layers: a neighbor in no group has none",
    "layers: a peer-group has no group layer",
    "alone: the neighbor's own value",
    "alone: the group's value",
    "alone: the value of neighbor-defaults",
    "alone: neighbor-defaults under a group that does not set it",
    "alone: the default where no layer writes it",
    "alone: a YANG default of neighbor-defaults is a layer that writes",
    "alone: a leaf neighbor-defaults has not comes from the group or the default",
    "number: own, group, neighbor-defaults and default",
    "string: remote-as from the group, a number of its own",
    "peer-group: only the neighbor's own",
    "a peer-group resolves from itself and neighbor-defaults",
    "unit local-as: an option without the key takes the layer of the key",
    "unit local-as: the key at the neighbor leaves the group's options",
    "unit source: the neighbor's address replaces the group's interface",
    "unit source: the group's interface",
    "unit ttl: ttl-security-hops of the neighbor replaces the group's multihop",
    "unit ttl: the group's multihop",
    "unit: none where no layer writes a key",
    "unit: the leaves of each unit",
    "leaf-list: the neighbor's list replaces the group's",
    "leaf-list: the group's list whole",
    "leaf-list: none",
    "rule remote-as: resolved",
    "rule remote-as: neither the neighbor nor its group",
    "rule remote-as: no group",
    "rule shutdown-message: 255 bytes",
    "rule shutdown-message: 256 bytes",
    "rule families: unicast alone",
    "rule families: labeled unicast alone",
    "rule families: both of IPv4",
    "rule families: both of IPv6",
    "walk: every basic leaf at a group and a member",
    "walk: an empty peer-group of the base instance",
    "walk: a neighbor leaf that is not built",
    "walk: a peer-group leaf that is not built",
    "walk: a family leaf that is not built",
    "walk: a family admin-state neighbor-defaults has not",
    "walk: a leaf-list of the session leaves is not built",
    "walk: an interface neighbor",
    "walk: a range of dynamic neighbors",
    "walk: a neighbor of a view",
    "walk: a peer-group of a view with its name only",
    "walk: a neighbor of the BGP of a tenant",
    "walk: remote-as from neither the neighbor nor its peer-group",
    "walk: remote-as from the peer-group",
    "walk: a shutdown message of 256 bytes from the peer-group",
    "walk: a shutdown message of 256 bytes of the neighbor",
    "walk: the same message at a peer-group without members",
    "walk: labeled unicast of the group beside unicast of neighbor-defaults",
    "walk: labeled unicast where neighbor-defaults disables unicast",
    "walk: both of IPv6 at the neighbor",
    "table: every row is one leaf of neighbor, with its owner's name",
    "table: every row is a leaf of peer-group, but a member's peer-group",
    "table: neighbor-defaults has a row's leaf exactly where the row says",
    "table: a row of a unit is a leaf of the unit",
    "table: the leaves of the units are leaves of neighbor",
    "schema: every leaf below neighbor is built or refused by its path",
    "schema: every leaf below peer-group is built or refused by its path",
]

for case in CASES:
    TestBgpModelNeighborRules.okfail(case)
