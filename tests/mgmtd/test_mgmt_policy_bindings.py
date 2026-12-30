# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os
import frrtest

# the program runs in the build tree, the modules are in the source tree
YANG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "yang")
os.environ["POLICY_YANG_DIR"] = YANG
os.environ["POLICY_FORMS_DIR"] = os.path.join(YANG, "policy")


class TestMgmtPolicyBindings(frrtest.TestMultiOut):
    program = "./test_mgmt_policy_bindings"


for name in (
    "every leaf that names a policy is a binding, and no other",
    "every binding that bgpd builds has a place with its family",
    "each binding has its place and its family",
    "a binding that is not built is refused",
    "a chain is refused with the path of its leaf and the policy",
    "the second name of a chain can end it",
    "the second name of a chain is checked",
    "a chain that is right at one place is checked at the next one",
    "a policy that a module with a strict name has not is refused",
    "a policy that a module with a loose name has not is no error",
    "a policy that IS-IS cannot apply is refused there",
    "external: a neighbor of the same AS takes the preference",
    "external: one of another AS does not",
    "external: by the word",
    "external: a neighbor whose AS its OPEN says is not known to be one",
    "external: a route that comes in has a preference",
    "external: the group alone is nobody's session",
    "external: a chain from the group",
    "external: the AS from the group",
    "external: a chain of its own in front of the one of the group",
    "external: an interface neighbor",
):
    TestMgmtPolicyBindings.okfail(name)
