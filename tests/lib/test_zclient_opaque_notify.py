# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZclientOpaqueNotify(frrtest.TestMultiOut):
    program = "./test_zclient_opaque_notify"


TestZclientOpaqueNotify.okfail("route types: 18 to 22 are reserved")
for wrapper in ("request notify", "drop notify"):
    TestZclientOpaqueNotify.okfail(wrapper + ": named protocol returns success")
    TestZclientOpaqueNotify.okfail(
        wrapper + ": named protocol sends one notify message"
    )
    TestZclientOpaqueNotify.okfail(wrapper + ": reserved protocol returns failure")
    TestZclientOpaqueNotify.okfail(wrapper + ": reserved protocol sends nothing")
