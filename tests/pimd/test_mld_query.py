# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestMldQuery(frrtest.TestMultiOut):
    program = "./test_mld_query"


TestMldQuery.onesimple("mldv1_general_query OK")
TestMldQuery.onesimple("mldv1_group_query OK")
TestMldQuery.onesimple("mldv2_general_query OK")
TestMldQuery.onesimple("mldv2_group_query OK")
TestMldQuery.onesimple("mldv2_group_source_query OK")
TestMldQuery.onesimple("mldv2_query_querier_source OK")
for case in (
    "without_a_policy",
    "policy_that_nothing_defines",
    "its_group",
    "another_group",
    "a_list_of_sources",
    "every_source",
    "only_what_has_a_source",
    "only_what_has_no_source",
):
    TestMldQuery.onesimple("mld_report_{} OK".format(case))
TestMldQuery.exit_cleanly()
