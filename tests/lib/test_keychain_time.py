# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestKeychainTime(frrtest.TestMultiOut):
    program = "./test_keychain_time"


CASES = [
    "a span holds at each second",
    "a span's next change",
    "the key a chain signs with",
    "the key a chain signs with among the usable keys",
    "the key that verifies an id",
    "the key that verifies an id or one above",
    "the next change of the chain's send state",
    "the next change of the chain's accept state",
    "lib's lookups: a key without start that has ended",
    "lib's lookups: a key to come and a key that holds",
]

for case in CASES:
    TestKeychainTime.okfail(case)
