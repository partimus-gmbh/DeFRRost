# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRdText(frrtest.TestMultiOut):
    program = "./test_bgp_rd_text"


for mode in ("plain", "dot", "dotplus"):
    TestBgpRdText.okfail("%s, two that differ have two texts" % mode)
    TestBgpRdText.okfail("%s, the text is read as the same one" % mode)
