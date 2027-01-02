# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpCfgStored(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


TestBgpCfgStored.okfail("timer removal, zebra takes it")
TestBgpCfgStored.okfail("timer removal, zebra fails")
TestBgpCfgStored.okfail("timer removal, the default before, zebra fails")
TestBgpCfgStored.okfail("timer set, zebra takes it")
TestBgpCfgStored.okfail("timer set, zebra fails")
TestBgpCfgStored.okfail("timer set, the same before, zebra fails")
# printed after the cases of every part
TestBgpCfgStored.okfail("the process after the cases")
