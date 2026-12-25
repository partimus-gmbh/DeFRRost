# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPbrRuleState(frrtest.TestMultiOut):
    program = "./test_pbr_rule_state"


TestPbrRuleState.okfail("the rule is there when it is wanted, in every order")
TestPbrRuleState.okfail("the state is what zebra has done")
TestPbrRuleState.okfail("a rule is gone when zebra has none and will have none")
TestPbrRuleState.okfail("a failed message is sent again at the next look")
TestPbrRuleState.okfail("a look at the same facts sends nothing")
