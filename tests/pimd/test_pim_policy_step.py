# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPimPolicyStep(frrtest.TestMultiOut):
    program = "./test_pim_policy_step"


TestPimPolicyStep.okfail("the list of an RP maps the groups of its instance once")
TestPimPolicyStep.okfail("a list that two instances name maps the groups of both")
TestPimPolicyStep.okfail("the list of the SSM range is asked again once")
TestPimPolicyStep.okfail("the list of the dense mode is asked again once")
TestPimPolicyStep.okfail("the list of the switchover is asked again once")
TestPimPolicyStep.okfail("the list of a lookup mode is asked again once")
TestPimPolicyStep.okfail("the list of a candidate RP is announced once")
TestPimPolicyStep.okfail("the list of the embedded RPs is asked again once")
TestPimPolicyStep.okfail("the policy of a proxy is asked again once")
TestPimPolicyStep.okfail("a policy that nobody names does nothing")
TestPimPolicyStep.okfail("a list that nobody names does nothing")
TestPimPolicyStep.okfail("the lists of two RPs are one mapping of the groups")
TestPimPolicyStep.okfail("the lists of two candidates are one announcement")
TestPimPolicyStep.okfail("the lists of two kinds are one effect each")
TestPimPolicyStep.okfail("the lists of two instances are one effect in each")
TestPimPolicyStep.okfail("two entries of one list are one change")
TestPimPolicyStep.okfail("nothing happens before the commit is over")
TestPimPolicyStep.okfail("then all of it once")
TestPimPolicyStep.okfail("a list that every binding names is one effect for each")
TestPimPolicyStep.okfail("a list that a binding had before does nothing for it")
TestPimPolicyStep.okfail("lists that go are one effect each")
TestPimPolicyStep.okfail("a list that comes back is one effect")
TestPimPolicyStep.okfail("a list that is replaced in one commit is one effect")
TestPimPolicyStep.okfail("a policy and an access list are asked for each packet")
TestPimPolicyStep.okfail("nothing happens behind the end of the daemon")
TestPimPolicyStep.onesimple("end.")
TestPimPolicyStep.exit_cleanly()
