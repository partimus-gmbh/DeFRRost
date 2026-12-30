# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyStepAccess(frrtest.TestMultiOut):
    program = "./test_policy_step_access"


for name in (
    "beside: a daemon sets the step behind the hooks",
    "beside: a daemon sets the hooks behind the step",
    "beside: an access list is told to its hook once, with no step",
    "beside: a prefix list is one step and no hook",
    "beside: the hooks are before the step, whose set has no access list",
    "beside: a list of MAC addresses is the step's",
    "beside: a change outside of a commit is told at once",
    "beside: a map is one step and no hook",
    "beside: a map that names the access list is in the step's set, the list is not",
    "beside: an access list that goes is told by its name and is not found",
    "one hook: what the other one would tell goes nowhere",
    "one hook: it is called and no step is",
    "alone: without a hook an access list is the step's",
    "alone: an access list that goes is in the set of whoever holds it",
):
    TestPolicyStepAccess.okfail(name)
