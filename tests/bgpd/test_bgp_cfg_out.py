# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpCfgOut(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_out"


TestBgpCfgOut.okfail("empty after init")
TestBgpCfgOut.okfail("empty prints nothing")
TestBgpCfgOut.okfail("three chunks in a list")
TestBgpCfgOut.okfail("order kept")
TestBgpCfgOut.okfail("long chunk has its length")
TestBgpCfgOut.okfail("long chunk whole, next chunk behind it")
TestBgpCfgOut.okfail("ended output is empty again")
TestBgpCfgOut.okfail("stored, then warned")
TestBgpCfgOut.okfail("stored, then refused")
TestBgpCfgOut.okfail("no output, accepted")
TestBgpCfgOut.okfail("no output, refused")
TestBgpCfgOut.okfail("no output, warned")
TestBgpCfgOut.okfail("no output, no match")
TestBgpCfgOut.okfail("no output, stored then warned")
TestBgpCfgOut.okfail("no output, stored then refused")
TestBgpCfgOut.okfail("fini empties")
