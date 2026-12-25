# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPeerTimers(frrtest.TestMultiOut):
    program = "./test_bgp_peer_timers"


TestBgpPeerTimers.okfail("no flag: the instance's timers")
TestBgpPeerTimers.okfail("timers: the peer's hold time and keepalive")
TestBgpPeerTimers.okfail("timers connect: the peer's connect retry alone")
TestBgpPeerTimers.okfail("both flags: the peer's three")
TestBgpPeerTimers.okfail("own hold time 0 under the instance's 180")
TestBgpPeerTimers.okfail("own hold time 180 under the instance's 0")
TestBgpPeerTimers.okfail("flags gone: the instance's again, its 0 included")
TestBgpPeerTimers.okfail("the instance's values read when asked, not kept")
