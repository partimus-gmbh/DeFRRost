# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpLabelPair(frrtest.TestMultiOut):
    program = "./test_bgp_label_pair"


TestBgpLabelPair.okfail("every next hop with every label")
TestBgpLabelPair.okfail("next hop and label are of one router")
TestBgpLabelPair.okfail(
    "a route that is not sent has a word of its own, one that is has none"
)
