# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestStaticBackend(frrtest.TestMultiOut):
    program = "./test_static_backend"


TestStaticBackend.okfail("staticd: the callback tables fit the modules")
TestStaticBackend.okfail("staticd: every configuration path names a node")
TestStaticBackend.okfail("staticd: every operational path names a node")
TestStaticBackend.okfail("staticd: every node that runs a module's rules exists")
TestStaticBackend.okfail("staticd: the configuration paths are closed")
