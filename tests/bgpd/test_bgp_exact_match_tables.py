# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpExactMatchTables(frrtest.TestMultiOut):
    program = "./test_bgp_exact_match_tables"


# The cases in the order the program prints them.
for case in [
    "BGP-LS walks in the order of its keys",
    "BGP-LS finds a key and nothing else",
    "BGP-LS goes on after a destination gone while paused",
    "FlowSpec walks in the order of its keys",
    "FlowSpec finds a key and nothing else",
    "FlowSpec goes on after a destination gone while paused",
    "BGP-LS frees the NLRI of a destination a walk's step frees",
    "every destination and table is freed",
]:
    TestBgpExactMatchTables.okfail("exact match tables, %s" % case)
