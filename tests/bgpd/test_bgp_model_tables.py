# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelTables(frrtest.TestMultiOut):
    program = "./test_bgp_model_tables"


CASES = [
    "tables: bgpd's callback tables fit its modules",
    "tables: an entry of the root list vrf is an object of bgpd's apply",
    "tables: bgpd answers no state below the root list vrf",
    "tables: a bridge domain, a domain and the node's EVPN are objects of bgpd's apply",
    "tables: the classic VRFs keep lib's callbacks",
    "paths: every configuration path of bgpd names a node of the schema",
    "paths: every path bgpd's rules validate on names a node of the schema",
    "paths: bgpd's rules validate on the root list vrf",
    "paths: bgpd's rules validate on the bridge domains",
    "paths: the paths bgpd takes hold every node their references, musts and whens read",
]

for case in CASES:
    TestBgpModelTables.okfail(case)
