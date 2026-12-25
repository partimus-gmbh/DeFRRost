# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnOwn(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_own"


RULES = [
    "a host that wins is announced",
    "a beaten host is not announced, unless both are static",
    "a host that zebra took back is not announced",
    "a wait changes nothing, a host that zebra says is announced",
    "the same question again changes nothing",
    "zebra hears of the peer's path that is best",
    "zebra does not hear again of a path that took the host",
]

TestBgpEvpnOwn.okfail("evpn own path, every state")
for rule in RULES:
    TestBgpEvpnOwn.okfail("evpn own path, every sequence, " + rule)
