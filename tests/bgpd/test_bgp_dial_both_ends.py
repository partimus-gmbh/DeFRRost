# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpDialBothEnds(frrtest.TestMultiOut):
    program = "./test_bgp_dial_both_ends"


for model in ("every end is heard", "an end is silent"):
    for name in (
        "a dial that waits has what it waits for",
        "no end waits for one that waits",
        "a session comes from every state",
    ):
        TestBgpDialBothEnds.okfail("%s: %s" % (model, name))
