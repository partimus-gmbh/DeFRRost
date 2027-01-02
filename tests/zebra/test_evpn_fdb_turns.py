# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnFdbTurns(frrtest.TestMultiOut):
    program = "./test_evpn_fdb_turns"


# the checks of the program, in the order it runs them
CASES = [
    "every sequence of five events, one may be out",
    "every sequence of five events, two may be out",
    "every sequence of five events, a row takes another one along",
    "group: the bridge's row goes in front of the device's at its end",
    "many: as many as allowed are out, one answer makes room for one",
    "many: a key that waits is sent once, with its last wish",
    "many: the bound is that of both tables, and the bridge's rows go first",
    "many: the neighbors are in the bound too, behind the rows of the MACs",
    "many: an answer that nobody waits for makes room too",
    "many: a turn of keys that sleep plans the next one, and the last one none",
    "many: what sleeps is kicked all at once, and nothing else",
    "many: it is awake behind that",
]

for case in CASES:
    TestEvpnFdbTurns.okfail(case)
