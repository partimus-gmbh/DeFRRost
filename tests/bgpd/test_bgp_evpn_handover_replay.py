# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnHandoverReplay(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_handover_replay"


for case in [
    "the start",
    "a goodbye that waited for its EVI has a timer again",
    "and goes behind its second",
    "each order behind open EVIs",
    "each order behind the goodbye of a port",
    "each order behind a route that is held back",
    "each order behind the goodbye of an EVI that left",
    "each order behind the goodbye of a disabled segment",
    "planted: an EVI that the next zebra left out counts as at the port",
    "planted: a disabled segment is given up, whatever is known",
    "planted: a goodbye without its timer",
    "a long order of zebras that come and go",
]:
    TestBgpEvpnHandoverReplay.okfail(case)
TestBgpEvpnHandoverReplay.onesimple("end.")
