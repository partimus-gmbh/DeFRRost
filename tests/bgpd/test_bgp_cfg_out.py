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
TestBgpCfgOut.okfail("no output, flag conflict")
TestBgpCfgOut.okfail("fini empties")
TestBgpCfgOut.okfail("handing on: nothing told before a text")
TestBgpCfgOut.okfail("handing on: a text arrives when it is added")
TestBgpCfgOut.okfail("handing on: each text once, in order, a long one whole")
TestBgpCfgOut.okfail("handing on: no text is kept")
TestBgpCfgOut.okfail("handing on: fini changes nothing")
TestBgpCfgOut.okfail("vty output: a text is printed when it is added")
TestBgpCfgOut.okfail("vty output: what the handler prints lies between the texts")
TestBgpCfgOut.okfail("vty output: the result prints no text again")
