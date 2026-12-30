# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os

import frrtest

HERE = os.path.dirname(os.path.realpath(__file__))
os.environ["POLICY_PLACES_TBL"] = os.path.join(HERE, "../lib/test_policy_places.tbl")


class TestOspfPolicyClauses(frrtest.TestMultiOut):
    program = "./test_ospf_policy_clauses"


TestOspfPolicyClauses.okfail("set, add and subtract over every metric")
TestOspfPolicyClauses.okfail("a minimum and a maximum over every metric")
TestOspfPolicyClauses.okfail("the bounds of one entry, in every order of writing")
TestOspfPolicyClauses.okfail("the next hop, by its own family")
TestOspfPolicyClauses.okfail("the interface of the next hop, in its VRF")
TestOspfPolicyClauses.okfail("the tag, also one that was set before")
TestOspfPolicyClauses.okfail("the type of the metric")
TestOspfPolicyClauses.okfail("what an asked policy leaves of the metric")
TestOspfPolicyClauses.okfail("a row for each leaf that the check takes")
