# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhLoop(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_loop"


# the checks of test_zebra_evpn_mh_loop.c, in the order it runs them
for case in [
    "kernel: what a place takes",
    "kernel: a put at a taken key",
    "kernel: what a delete reaches",
    "kernel: a plain ingress qdisc",
    "kernel: a shared block",
    "kernel: a look in three steps",
    "oracle: the right filters, and each one missing",
    "oracle: wrong filters",
    "wish: which filters a node needs",
    "book: what a filter can do",
    "book: what a device can do",
]:
    TestZebraEvpnMhLoop.okfail(case)
