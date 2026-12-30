# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPimPolicyReaders(frrtest.TestMultiOut):
    program = "./test_pim_policy_readers"


for reader in (
    "the filter of joins",
    "the filter of reports",
    "the filter of the proxy",
    "the neighbors",
    "the range of SSM",
    "the shared tree",
    "the dense mode",
    "the sources of registers",
    "the boundary",
    "the foreign RPs",
    "the RPF lookup of a group",
    "the RPF lookup of a source",
    "the groups of an RP",
    "the groups of a candidate RP",
):
    for case in (
        "without a name",
        "with a name that nothing defines",
        "the name arrives",
        "a list without a prefix",
        "another prefix",
        "a prefix of one length",
        "the name goes",
        "the name comes back",
        "the binding goes",
        "a name that is there",
    ):
        TestPimPolicyReaders.okfail("{}: {}".format(reader, case))
for case in (
    "the list refuses what the policy takes",
    "the policy alone",
    "a group that is none",
):
    TestPimPolicyReaders.okfail("a filter with an access list: {}".format(case))
for reader in (
    "the filter of joins",
    "the filter of reports",
    "the filter of the proxy",
):
    for case in (
        "a policy that it can not apply",
        "a policy that it can not apply in the place of its own",
    ):
        TestPimPolicyReaders.okfail("{}: {}".format(reader, case))
for case in (
    "without an RP",
    "an RP whose list nothing defines",
    "the list arrives",
    "the list has another prefix",
    "the list has the prefix again",
    "the list goes",
    "the list comes back",
    "the RP goes",
):
    TestPimPolicyReaders.okfail("a receiver that is there: {}".format(case))
for case in ("a changed list", "a list that no mode has"):
    TestPimPolicyReaders.okfail("an RPF lookup that is there: {}".format(case))
for case in (
    "every group leaves it",
    "no group leaves it",
    "with a list that nothing defines every group leaves it",
    "the list has the group",
    "a member comes for a group that is not in the list",
    "the list has another group",
    "a member comes for a group of the list",
    "the list has the first group in the place of the second",
    "the list goes",
    "the binding goes",
):
    TestPimPolicyReaders.okfail(
        "the shared tree of a group with members: {}".format(case)
    )
TestPimPolicyReaders.okfail("a source of SSM: its group is another kind for a while")
for case in (
    "without a list",
    "the range has the group",
    "the range has another group",
    "the binding goes",
    "the binding comes",
    "it comes while the range has the group",
    "the interface asks for it again",
    "it is there and the range has another group",
    "the range has the group again",
    "the list goes",
    "the group goes",
):
    TestPimPolicyReaders.okfail("a static group: {}".format(case))
TestPimPolicyReaders.okfail("the groups of a candidate RP: none is a negative prefix")
for caller in (
    "an IGMPv2 report",
    "an IGMPv3 report for a group",
    "an IGMPv3 change to a group",
    "an IGMPv3 report with a source",
    "a join",
    "a group for the proxy",
    "a source for the proxy",
):
    for case in (
        "a policy that nothing defines",
        "its group",
        "another group",
        "a list of sources",
        "every source",
        "only what has a source",
        "only what has no source",
        "without a policy",
    ):
        TestPimPolicyReaders.okfail("{}: {}".format(caller, case))
for case in (
    "it is none yet",
    "it begins",
    "a static group is in the range of SSM",
    "a source where another router forwards",
    "no static group is in the range of SSM",
    "with a policy that nothing defines",
    "the policy arrives",
    "its list has another prefix",
    "a list without a prefix",
    "its list has the prefix again",
    "the policy goes, a join of its own stays",
    "the binding goes",
    "the binding comes",
    "it ends",
    "a list that changes behind its end",
):
    TestPimPolicyReaders.okfail("a proxy whose members are there: {}".format(case))
TestPimPolicyReaders.exit_cleanly()
