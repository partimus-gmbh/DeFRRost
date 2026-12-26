# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhRows(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_rows"


# the checks of test_zebra_evpn_mh_rows.c, in the order it runs them
CASES = [
    "rows: what closes lets no frame pass",
    "rows: closed, every state",
    "rows: all-active, every state",
    "rows: no segment, every state",
    "rows: a row somebody has changed",
    "rows: a filter of somebody else",
    "rows: a hook that cannot be read",
    "rows: the forwarder's drop goes, whatever stays in the way of a peer's",
    "rows: what leaves untagged beside a closed VLAN, and what keeps it dark",
    "rows: every two changes, any part of the messages",
    "fault: an accept does not ask",
    "fault: a delete does not ask",
    "fault: a peer's marker alone does not count",
    "fault: a doubt about the port is not told",
    "fault: a question that failed leaves the native VLAN open",
    "fault: a VLAN without an EVI is forgotten",
    "fault: what opens is sent behind a change",
    'fault: "closed" while the accept is on its way',
    'fault: "open" before it was seen',
    "fault: the last trace of a closed port goes",
    "fault: an index to come is none",
    "fault: a changed row counts as right",
    "fault: a changed row is not told",
    "fault: a filter of somebody else is not told",
    "fault: a hook that cannot be read is written",
    "fault: what this run has written waits for the start",
    "fault: the filters for a peer are on their way, and nobody waits",
    "fault: a closed port opens for a peer that nothing will filter",
]

for case in CASES:
    TestZebraEvpnMhRows.okfail(case)
