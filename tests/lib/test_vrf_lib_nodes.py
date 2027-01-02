# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVrfLibNodes(frrtest.TestMultiOut):
    program = "./test_vrf_lib_nodes"


TestVrfLibNodes.okfail("lib: the classic nodes of lib's table are FRR_VRF_LIB_NODES")
TestVrfLibNodes.okfail("lib: the classic list keeps its life cycle and its state")
TestVrfLibNodes.okfail("lib: the root list is an object")
TestVrfLibNodes.okfail("lib: the root list has no configuration callback of its own")
TestVrfLibNodes.okfail("lib: the root list gives no state")
TestVrfLibNodes.okfail("lib: the root list says another process answers its state")
TestVrfLibNodes.okfail("lib: nothing below the root list has an entry")
