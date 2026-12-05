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
TestBgpCfgStored.okfail("per-vrf sid removal, none configured, a per-af sid")
TestBgpCfgStored.okfail("per-vrf sid removal, an index, a per-af sid")
TestBgpCfgStored.okfail("per-vrf sid removal, auto, a per-af sid")
TestBgpCfgStored.okfail("per-vrf sid removal, an explicit sid, a per-af sid")
TestBgpCfgStored.okfail("per-vrf sid removal, an index, a unicast sid")
TestBgpCfgStored.okfail("per-vrf sid removal, auto, a per-af and a unicast sid")
# printed after the cases of every part
TestBgpCfgStored.okfail("the process after the cases")
