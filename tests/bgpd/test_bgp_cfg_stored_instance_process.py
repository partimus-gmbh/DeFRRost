# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_instance_process.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredInstanceProcess(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


TestBgpCfgStoredInstanceProcess.okfail("local MAC set, the call succeeds")
TestBgpCfgStoredInstanceProcess.okfail("local MAC set, the call fails")
TestBgpCfgStoredInstanceProcess.okfail("local MAC removal, the call succeeds")
TestBgpCfgStoredInstanceProcess.okfail(
    "local MAC removal, the call finds no live VNI and the removal succeeds"
)
TestBgpCfgStoredInstanceProcess.okfail(
    "community alias set, a pair, the pair again, another alias for it"
)
TestBgpCfgStoredInstanceProcess.okfail(
    "community alias set, an alias left behind is deleted before the warning"
)
TestBgpCfgStoredInstanceProcess.okfail(
    "community alias set, nothing left behind and the same warning"
)
