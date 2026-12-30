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
for case in (
    "of_any_source",
    "range_that_nothing_defines",
    "range_gets_the_group",
    "report_for_a_group_of_the_range",
    "range_has_the_other_group",
    "range_has_both_groups",
    "range_goes",
    "binding_goes",
    "binding_comes",
    "standard_range_is_not_asked",
    "standard_range",
    "boundary_that_nothing_defines",
    "boundary_has_a_group",
    "boundary_has_the_group_of_mldv1",
    "boundary_goes",
):
    TestMldQuery.onesimple("mld_members_{} OK".format(case))
TestMldQuery.exit_cleanly()
