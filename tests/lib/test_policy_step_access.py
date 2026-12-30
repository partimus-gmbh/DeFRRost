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
    "beside: a commit of a prefix list alone is one step and no hook",
    "beside: a commit of a policy alone is one step and no hook",
    "beside: the hooks are before the step, whose set has no access list",
    "beside: a change outside of a commit is told at once",
    "beside: an access list that goes is told by its name and is not found",
    "beside: a list that a hook was told is not the step's when the hook takes the hooks away",
    "beside: the hooks are back",
    "hold: a dispatch calls the hooks and the step, and the end calls nothing again",
    "hold: the set of the step stays open behind the dispatch",
    "hold: a commit that is aborted calls nothing",
    "hold: a commit that changes neither calls nothing",
    "hold: both go",
    "vote: the daemon is asked when the name of a VRF in Linux changes",
    "vote: the daemon is asked when the reserved ranges are allowed",
    "vote: the daemon is asked when they are not any more",
    "vote: it is not asked for another change",
    "sent: a path of the policies or the access lists that is no node is refused",
    "sent: a path of another daemon that is no node is ignored",
    "one hook: what the other one would tell goes nowhere",
    "one hook: it is called and no step is",
    "alone: without a hook an access list is the step's",
    "alone: an access list that goes is in the set of whoever holds it",
):
    TestPolicyStepAccess.okfail(name)
