# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpNhtSearch(frrtest.TestMultiOut):
    program = "./test_bgp_nht_search"


# the searches of test_bgp_nht_search.c, in the order it runs them
TestBgpNhtSearch.okfail("a dial that fails later, zebra connected")
TestBgpNhtSearch.okfail("a dial that fails at once, zebra connected")
TestBgpNhtSearch.okfail("a dial that fails later, zebra never seen")
TestBgpNhtSearch.okfail("a dial that fails at once, zebra never seen")
