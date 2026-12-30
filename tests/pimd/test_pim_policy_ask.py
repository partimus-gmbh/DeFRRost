# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPimPolicyAsk(frrtest.TestMultiOut):
    program = "./test_pim_policy_ask"


TestPimPolicyAsk.okfail("a list covers an address whatever lengths its entry has")
TestPimPolicyAsk.okfail("a list takes the length of a host or not")
TestPimPolicyAsk.okfail("the longest prefix is what a list offers for an RP")
TestPimPolicyAsk.okfail("a dense group and an embedded RP are what the list covers")
TestPimPolicyAsk.okfail("each question is one hit")
TestPimPolicyAsk.okfail("a prefix-list with the same entries answers the same")
TestPimPolicyAsk.okfail("a range of groups is one of the entry that covers all of it")
TestPimPolicyAsk.okfail("a range that no entry covers has no RP")
TestPimPolicyAsk.okfail("a list that nothing defines takes nothing")
TestPimPolicyAsk.okfail("every group may be dense then")
TestPimPolicyAsk.okfail("a list without an entry takes nothing")
TestPimPolicyAsk.okfail("nor does a list of the other family")
TestPimPolicyAsk.okfail(
    "a candidate announces each multicast prefix once, the longest first"
)
TestPimPolicyAsk.okfail("no group of a list that nothing defines")
TestPimPolicyAsk.okfail("as many as the message has room for")
TestPimPolicyAsk.okfail("a name that nothing defines lets nothing through")
TestPimPolicyAsk.okfail("a source, and no join for all of them")
TestPimPolicyAsk.okfail("the source 0 is a join for all sources")
TestPimPolicyAsk.okfail("a group")
TestPimPolicyAsk.okfail(
    "a list of groups covers an address whatever lengths its entry has"
)
TestPimPolicyAsk.okfail("a list of sources is not asked for the group")
TestPimPolicyAsk.okfail("where the join came in")
TestPimPolicyAsk.okfail("where the source is")
TestPimPolicyAsk.okfail("the family is that of the daemon")
TestPimPolicyAsk.okfail("an entry of the other family is not asked")
TestPimPolicyAsk.okfail("what one policy leaves open the next one decides")
TestPimPolicyAsk.onesimple("end.")
TestPimPolicyAsk.exit_cleanly()
