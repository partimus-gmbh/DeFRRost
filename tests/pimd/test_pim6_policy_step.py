# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPim6PolicyStep(frrtest.TestMultiOut):
    program = "./test_pim6_policy_step"


TestPim6PolicyStep.okfail("the list of an RP maps the groups of its instance once")
TestPim6PolicyStep.okfail("a list that two instances name maps the groups of both")
TestPim6PolicyStep.okfail("the list of the SSM range is asked again once")
TestPim6PolicyStep.okfail("the list of the dense mode is asked again once")
TestPim6PolicyStep.okfail("the list of the switchover is asked again once")
TestPim6PolicyStep.okfail("the list of a lookup mode is asked again once")
TestPim6PolicyStep.okfail("the list of a candidate RP is announced once")
TestPim6PolicyStep.okfail("the list of the embedded RPs is asked again once")
TestPim6PolicyStep.okfail("the policy of a proxy is asked again once")
TestPim6PolicyStep.okfail("a policy that nobody names does nothing")
TestPim6PolicyStep.okfail("a list that nobody names does nothing")
TestPim6PolicyStep.okfail("the lists of two RPs are one mapping of the groups")
TestPim6PolicyStep.okfail("the lists of two candidates are one announcement")
TestPim6PolicyStep.okfail("the lists of two kinds are one effect each")
TestPim6PolicyStep.okfail("the lists of two instances are one effect in each")
TestPim6PolicyStep.okfail("two entries of one list are one change")
TestPim6PolicyStep.okfail("nothing happens before the commit is over")
TestPim6PolicyStep.okfail("then all of it once")
TestPim6PolicyStep.okfail("a list that every binding names is one effect for each")
TestPim6PolicyStep.okfail("a list that a binding had before does nothing for it")
TestPim6PolicyStep.okfail("lists that go are one effect each")
TestPim6PolicyStep.okfail("a list that comes back is one effect")
TestPim6PolicyStep.okfail("a list that is replaced in one commit is one effect")
TestPim6PolicyStep.okfail("a policy and an access list are asked for each packet")
TestPim6PolicyStep.okfail("nothing happens behind the end of the daemon")
TestPim6PolicyStep.onesimple("end.")
TestPim6PolicyStep.exit_cleanly()
