# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpBfdDecide(frrtest.TestMultiOut):
    program = "./test_bgp_bfd_decide"


TestBgpBfdDecide.okfail("Down after Up ends an established session")
TestBgpBfdDecide.okfail("Down after Up under BGP hold time 0 arms the BFD hold timer")
TestBgpBfdDecide.okfail(
    "Down after Up in graceful restart is kept only with the peer's C bit clear"
)
TestBgpBfdDecide.okfail(
    "Down after Up keeps a session not established or come up after it"
)
TestBgpBfdDecide.okfail("Down not after Up keeps the session")
TestBgpBfdDecide.okfail("Admin Down keeps the session")
TestBgpBfdDecide.okfail(
    "Up starts a session not established or releases the strict hold"
)
TestBgpBfdDecide.okfail("a repeated state does nothing")
TestBgpBfdDecide.okfail("every combination of the inputs")
