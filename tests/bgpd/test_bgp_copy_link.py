# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpCopyLink(frrtest.TestMultiOut):
    program = "./test_bgp_copy_link"


# every order of the eight events the universe enables, run from a fresh state
TestBgpCopyLink.onesimple("copy link: 959 orders of 8 events")
TestBgpCopyLink.okfail("copy link: every order")
TestBgpCopyLink.okfail("copy link: a source freed while a copy holds it")
TestBgpCopyLink.okfail("copy link: the audit finds what is wrong")
