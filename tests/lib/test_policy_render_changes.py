# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyRenderChanges(frrtest.TestMultiOut):
    program = "./test_policy_render_changes"


for what in (
    "the objects say what the tree says",
    "a policy decides and answers as its parts say",
    "nothing is left of an empty configuration",
    "no memory is left of it",
    "a daemon that refuses a policy keeps what it has",
    "a change gives what the new state gives from nothing",
    "the step has what changed and what reaches it",
    "one step for a change, none for a description",
    "a name is held by the contents that point to it",
    "a statement that is held stays where it is",
    "every configuration is taken",
    "nothing is left of a daemon that ended",
):
    TestPolicyRenderChanges.okfail(what)
TestPolicyRenderChanges.exit_cleanly()
