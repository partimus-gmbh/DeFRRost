# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelVpnSources(frrtest.TestMultiOut):
    program = "./test_bgp_model_vpn_sources"


# The cases in the order the program prints them.
for case in [
    "random trees: the set answers as a walk for each name",
    "random trees: the instance of the underlay is the one the domain names",
    "random trees: all parse, and all answers are many",
    "an empty tree has no source",
    "random commits: bgpd holds exactly the sources of the tree as sources",
    "random commits: each instance holds the imports of its entries, direct where they say so",
    "random commits: all are taken, and many have sources",
    "tenants that import nothing: a check walks as many entries for each of 100 as of 1",
    "tenants that import nothing: a commit walks as many entries for each of 100 as of 1",
    "tenants that import nothing: a check searches no entry by name for each",
    "tenants that import nothing: a commit searches no entry by name for each",
    "tenants that import: a check walks as many entries for each of 100 as of 1",
    "tenants that import: a commit walks as many entries for each of 100 as of 1",
    "tenants that vrf default imports: a check walks as many entries for each of 100 as of 1",
    "tenants that vrf default imports: a commit walks as many entries for each of 100 as of 1",
]:
    TestBgpModelVpnSources.okfail(case)
