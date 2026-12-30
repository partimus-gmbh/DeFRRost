# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os

import frrtest

HERE = os.path.dirname(os.path.realpath(__file__))
os.environ["POLICY_PLACES_TBL"] = os.path.join(HERE, "../lib/test_policy_places.tbl")


class TestZebraPolicyClauses(frrtest.TestMultiOut):
    program = "./test_zebra_policy_clauses"


TestZebraPolicyClauses.okfail("the address of a next hop, by its own family")
TestZebraPolicyClauses.okfail("a prefix list of next hops, by its own family")
TestZebraPolicyClauses.okfail("a blackhole, of both families")
TestZebraPolicyClauses.okfail("the interface of a next hop, in its VRF")
TestZebraPolicyClauses.okfail("the length of a prefix, by its family")
TestZebraPolicyClauses.okfail("protocol, instance and tag of the route")
TestZebraPolicyClauses.okfail(
    "the source address, and what an asked policy leaves of it"
)
TestZebraPolicyClauses.okfail("a row for each leaf that the check takes")
