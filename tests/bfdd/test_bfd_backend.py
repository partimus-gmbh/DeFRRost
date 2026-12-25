# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBfdBackend(frrtest.TestMultiOut):
    program = "./test_bfd_backend"


TestBfdBackend.okfail("bfdd: the callback tables fit the modules")
TestBfdBackend.okfail("bfdd: every configuration path names a node")
TestBfdBackend.okfail("bfdd: every operational path names a node")
TestBfdBackend.okfail("bfdd: every node that runs a module's rules exists")
TestBfdBackend.okfail("bfdd: the configuration paths are closed")
