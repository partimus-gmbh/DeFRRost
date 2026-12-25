# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpNhtTold(frrtest.TestMultiOut):
    program = "./test_bgp_nht_told"


# the cases of test_bgp_nht_told.c, in the order it runs them
TestBgpNhtTold.okfail("every event in every state of the neighbor")
TestBgpNhtTold.okfail("every word to a connection in every state")
TestBgpNhtTold.okfail("every sequence of four events")
