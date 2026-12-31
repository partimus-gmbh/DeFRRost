# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPolicyObject(frrtest.TestMultiOut):
    program = "./test_bgp_policy_object"


TestBgpPolicyObject.okfail("who sent the route and who gets it")
TestBgpPolicyObject.okfail("a called statement that accepts")
TestBgpPolicyObject.okfail("a called statement that does not")
TestBgpPolicyObject.okfail("a clause that needs a neighbor and has none")
