# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnFlood(frrtest.TestMultiOut):
    program = "./test_evpn_flood"


CASES = [
    "heard: an entry against the wish",
    "answer: what is done and what is tried again",
    "start: every event in every state",
    "keys: an address alone has an object, no group, no station and no VNI 0",
    "rest: a good answer ends the object",
    "order: a withdrawal waits for the answer to the append",
    "refused: shown, told once for an errno, and tried again behind a pause",
    "refused: one that is not queued is tried again too",
    "stop: the last word goes behind what is out, and nothing behind that",
    "device: its end takes the objects along, and none comes behind it",
    "turns: the flood entries go first",
    "walk: every order of events",
    "walk: each planted fault is found",
]

for case in CASES:
    TestEvpnFlood.okfail(case)
