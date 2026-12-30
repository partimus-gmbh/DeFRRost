# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPim6PolicyAsk(frrtest.TestMultiOut):
    program = "./test_pim6_policy_ask"


TestPim6PolicyAsk.okfail("a list covers an address whatever lengths its entry has")
TestPim6PolicyAsk.okfail("a list takes the length of a host or not")
TestPim6PolicyAsk.okfail("the longest prefix is what a list offers for an RP")
TestPim6PolicyAsk.okfail("a dense group and an embedded RP are what the list covers")
TestPim6PolicyAsk.okfail("each question is one hit")
TestPim6PolicyAsk.okfail("a prefix-list with the same entries answers the same")
TestPim6PolicyAsk.okfail("a range of groups is one of the entry that covers all of it")
TestPim6PolicyAsk.okfail("a range that no entry covers has no RP")
TestPim6PolicyAsk.okfail("a list that nothing defines takes nothing")
TestPim6PolicyAsk.okfail("every group may be dense then")
TestPim6PolicyAsk.okfail("and every group may have its RP inside")
TestPim6PolicyAsk.okfail("a list without an entry takes nothing")
TestPim6PolicyAsk.okfail("one without an entry refuses every RP inside of a group")
TestPim6PolicyAsk.okfail("nor does a list of the other family")
TestPim6PolicyAsk.okfail("one of the other family refuses it too")
TestPim6PolicyAsk.okfail("a name that nothing defines lets nothing through")
TestPim6PolicyAsk.okfail("a source, and no join for all of them")
TestPim6PolicyAsk.okfail("the source 0 is a join for all sources")
TestPim6PolicyAsk.okfail("a group")
TestPim6PolicyAsk.okfail(
    "a list of groups covers an address whatever lengths its entry has"
)
TestPim6PolicyAsk.okfail("a list of sources is not asked for the group")
TestPim6PolicyAsk.okfail("where the join came in")
TestPim6PolicyAsk.okfail("where the source is")
TestPim6PolicyAsk.okfail("the family is that of the daemon")
TestPim6PolicyAsk.okfail("an entry of the other family is not asked")
TestPim6PolicyAsk.okfail("what one policy leaves open the next one decides")
TestPim6PolicyAsk.onesimple("end.")
TestPim6PolicyAsk.exit_cleanly()
