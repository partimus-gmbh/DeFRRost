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
    "paths: each one that is written down",
    "worlds: all contents of the nine keys",
    "worlds: each look and each fact",
    "worlds: markers and clears of two bridges",
    "worlds: indexes of two devices",
    "fault: an old drop is left out of the state, condition 1",
    "fault: a marker on an access port is left out, condition 1",
    "fault: an access port that cannot be read is left out, condition 1",
    "fault: the filter of another at a forwarder without peers is left out, condition 1",
    "fault: the role changed during the pass, condition 1",
    "fault: the role changed during the pass and back, condition 1",
    "fault: the answer is always unknown, condition 1",
    "fault: the port of a segment without a bridge is not looked at, condition 1",
    "fault: the clear of the last pass counts, condition 2",
    "fault: a wrong clear goes beside its markers, condition 2",
    "fault: a device that moved in during the pass is not asked, condition 2",
    "fault: a put is not entered, condition 2",
    "fault: a failed look empties the evidence, condition 2",
    "fault: a mark at the key of a clear counts as a clear, condition 2",
    "fault: the start keeps a marker without a clear, condition 3",
    "fault: a marker without a clear is held long, condition 3",
    "fault: the first delete of a marker is left out, condition 3",
    "fault: an index is free when the peer goes, condition 4",
    "fault: a device that cannot be read is forgotten, condition 4",
    "fault: only VXLAN devices and bonds use an index, condition 4",
    "fault: the index in the mark is not read, condition 4",
    "fault: a part of the byte counts as nothing, condition 4",
    "fault: an index is given before all looks are entered, condition 4",
    "fault: the rest of an index begins at the last look that showed it, condition 4",
    "fault: an index with two addresses keeps one, condition 4",
    "fault: a delete does not name the kind, condition 5",
    "fault: a delete does not name the chain, condition 5",
    "fault: a delete on a plain ingress qdisc names the ingress, condition 5",
    "fault: a wrong clear is never repaired, condition 7",
    "fault: a second index of an address stays, condition 7",
    "fault: a clear waits for a device in another bridge, condition 7",
    "fault: a clear on a VXLAN device waits for markers, condition 7",
    "fault: a marker without a segment stays undecided, condition 7",
    "fault: the start keeps nothing, condition 9",
    "fault: the sixty seconds run without a configuration, condition 9",
    "fault: an old drop holds the start for good, condition 9",
    "fault: an old drop does not hold the start, condition 9",
    "fault: a failed look at the bridge is a missing clear, condition 9",
    "fault: the start keeps the drop of this run, condition 9",
    "fault: the start keeps a marker on an access port, condition 9",
    "fault: a later look makes a drop an old one, condition 9",
    "fault: no drop is an old one, condition 9",
]:
    TestZebraEvpnMhLoop.okfail(case)
