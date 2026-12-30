# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPim6PolicyReaders(frrtest.TestMultiOut):
    program = "./test_pim6_policy_readers"


for reader in (
    "the filter of joins",
    "the filter of reports",
    "the filter of the proxy",
    "the neighbors",
    "the range of SSM",
    "the shared tree",
    "the dense mode",
    "the sources of registers",
    "the foreign RPs",
    "the RPF lookup of a group",
    "the RPF lookup of a source",
    "the embedded RPs",
    "the groups of an RP",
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
        TestPim6PolicyReaders.okfail("{}: {}".format(reader, case))
for case in (
    "the list refuses what the policy takes",
    "the policy alone",
    "a group that is none",
):
    TestPim6PolicyReaders.okfail("a filter with an access list: {}".format(case))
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
    TestPim6PolicyReaders.okfail("a receiver that is there: {}".format(case))
for case in ("a changed list", "a list that no mode has"):
    TestPim6PolicyReaders.okfail("an RPF lookup that is there: {}".format(case))
for caller in (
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
        TestPim6PolicyReaders.okfail("{}: {}".format(caller, case))
TestPim6PolicyReaders.exit_cleanly()
