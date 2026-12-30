# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyChainAsk(frrtest.TestMultiOut):
    program = "./test_policy_chain_ask"


for name in (
    "a name that nothing defines yet rejects",
    "the first name decides",
    "the second name decides what the first one leaves open",
    "the order of the names is the order of the questions",
    "a name that is gone ends the chain with a reject",
    "a chain contains what any of its names does",
    "a chain contains it for the families of the entry alone",
    "another question has another answer",
    "a chain that is held has the new content",
    "the last of the most names is asked",
    "no chain accepts nothing and contains nothing",
):
    TestPolicyChainAsk.okfail(name)
