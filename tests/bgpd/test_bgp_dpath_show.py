# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpDpathShow(frrtest.TestMultiOut):
    program = "./test_bgp_dpath_show"


for case in [
    "a path of a table without a tenant",
    "the segments as they came",
    "the highest numbers",
    "nothing, no tenant",
    "nothing, a tenant without an id",
    "a tenant without an id",
    "at home",
    "of this domain",
    "not known",
    "by a gateway",
    "leaked here",
    "looped",
    "written here",
    "a long one",
]:
    TestBgpDpathShow.okfail(case + ", JSON: ")
    TestBgpDpathShow.okfail(case + ", text: ")
TestBgpDpathShow.okfail("a word for each closed door: ")
