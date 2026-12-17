# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
import frrtest


class TestVtyshLoad(frrtest.TestMultiOut):
    program = "./test_vtysh_load"


CHECKS = [
    "exit, 0, 2, 1 and 3 as the table says",
    "exit, only busy is sent again, an unknown outcome never",
    "exit, busy is retried 600 times every 100 ms, then 1",
    "result, the answer's kind, unknown when none parses, nothing unsubmitted",
    "capture, a capture not refused is a well formed payload",
    "capture, its lines are mgmtd's lines in file order with their numbers",
    "capture, an exit carries the last line before the one that made it, at the end the last line",
    "capture, replayed by the registered parents, every line comes in its match node and the end in CONFIG_NODE",
    "capture, a line whose node or text is refused refuses the capture for good",
    "capture, the section is the last record, its bytes as given",
    "capture, a vni after a vrf and another daemon's node",
    "capture, a line not the last read, a line after the end, a section before it or on a read line refuse",
    "reader, the payload is mgmtd's lines alone, each without the LF it was read with",
    "reader, replayed, each of mgmtd's lines comes in its match node, then mgmtd is in vtysh's node after it, at the end in CONFIG_NODE",
    "reader, an unmatched line, a line that cannot be captured or a read that stopped early refuses for good",
    "reader, the divider goes in without its LF, the section's bytes as given",
]

for check in CHECKS:
    TestVtyshLoad.okfail("%s: " % check)
