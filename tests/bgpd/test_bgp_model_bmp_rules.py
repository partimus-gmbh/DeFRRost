# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelBmpRules(frrtest.TestMultiOut):
    program = "./test_bgp_model_bmp_rules"


CASES = [
    "schema: every node below the bmp of a vrf is a row bgpd applies",
    "schema: every node below the bmp of a view is a row bgpd applies",
    "tree: every leaf of a station-group of vrf default",
    "tree: every leaf of a station-group of a view",
    "tree: a station-group of a tenant",
    "tree: no BMP",
    "monitor-instance: vrf default names a tenant",
    "monitor-instance: a tenant names vrf default",
    "monitor-instance: a view names vrf default and a tenant",
    "initiation: 255 characters of one byte",
    "initiation: 128 characters of two bytes",
    "initiation: 127 characters of two bytes in a view",
    "monitor-instance: vrf default names itself",
    "monitor-instance: a tenant names itself",
    "monitor-instance: a view is no l3vpn",
    "monitor-instance: a vrf the tree has not",
    "unbuilt: a leaf without its row",
    "unbuilt: a list entry without its row",
    "unbuilt: a leaf of the bmp container without its row",
    "unbuilt: none with every row",
    "first: none in a tree without BMP",
    "first: a station-group of a tenant",
    "first: the limit of a view",
    "instance: vrf default is the default instance",
    "instance: a tenant is its VRF",
    "instance: a tenant without vrf is its name",
]

for case in CASES:
    TestBgpModelBmpRules.okfail(case)
