# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestKeychainModel(frrtest.TestMultiOut):
    program = "./test_keychain_model"


CASES = [
    "a chain made: one update",
    "a chain made: its keys, algorithms and strings",
    "a chain made: a key without lifetime always signs and verifies",
    "a chain made: a send lifetime with an end time",
    "a key string changed: one update, the same objects",
    "an algorithm changed: one update",
    "a key removed: one update",
    "a key added with a duration: one update, the duration's seconds",
    "two chains changed in one commit: one update each",
    "a chain renamed: the old one removed, the new one updated",
    "a chain deleted: one removal, no update",
    "all chains deleted: one removal",
    "the same chain in either model: the same lib key",
]

for case in CASES:
    TestKeychainModel.okfail(case)
