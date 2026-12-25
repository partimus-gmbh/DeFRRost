# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnL2Nhg(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_l2_nhg"


for case in [
    "a segment comes, the deletes of the one before wait",
    "waiting deletes: ran to its end",
    "a segment comes, the deletes of the one before are refused",
    "refused deletes: ran to its end",
    "a group's change is refused, one of its members has left",
    "a refused change: ran to its end",
    "a group's change is refused, a peer has come",
    "the kernel takes it later",
    "the next try: ran to its end",
    "a next hop is deleted, that its group has lost it is not heard",
    "a lost message: ran to its end",
    "a segment comes and goes, its numbers are used again",
    "numbers: ran to its end",
    "no number is left, a peer and a segment come",
    "no number is left, the peer that has one leaves",
    "numbers are free again, the peer is told again",
    "no number: ran to its end",
    "the kernel has no group of the way yet",
    "the kernel has the group of the way",
    "the way has another node, its group is not told yet",
    "the way has another node, the kernel is asked",
    "the way has another node, the kernel refuses it",
    "the way has another node, the kernel has it",
    "a way: ran to its end",
]:
    TestZebraEvpnL2Nhg.okfail(case)

for order in [
    "read, configured, swept, a peer",
    "read, configured, a peer, swept",
    "configured, read, swept, a peer",
    "configured, read, a peer, swept",
]:
    for case in [
        "the first segment after the sweep",
        "a second segment",
        "ran to its end",
    ]:
        TestZebraEvpnL2Nhg.okfail("%s: %s" % (order, case))

for case in [
    "configured, read, swept, the other segment's peer, a peer",
    "the other segment first: ran to its end",
    "what an old zebra left is swept",
    "the sweep: ran to its end",
    "another program's next hop at the sweep",
    "the sweep and another program: ran to its end",
    "an old group ends, another program has the next hop of its low bits",
    "another program and an old group: ran to its end",
    "another program makes a next hop while zebra runs",
    "another program comes: ran to its end",
    "another program deletes its next hop, and the number is free",
    "another program goes: ran to its end",
]:
    TestZebraEvpnL2Nhg.okfail(case)
