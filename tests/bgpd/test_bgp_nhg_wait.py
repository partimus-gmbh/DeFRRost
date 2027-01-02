# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpNhgWait(frrtest.TestMultiOut):
    program = "./test_bgp_nhg_wait"


for what in ("does nothing more", "ends another one", "ends", "begins another one"):
    TestBgpNhgWait.okfail("every order: one that is served " + what)
TestBgpNhgWait.okfail("found: the end of an object that says no number is free")
TestBgpNhgWait.okfail("found: a number given back that nobody says")
TestBgpNhgWait.okfail("found: an object that ends and stays in the queue")
TestBgpNhgWait.exit_cleanly()
