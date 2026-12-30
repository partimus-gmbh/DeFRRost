# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestRoutemapBuild(frrtest.TestMultiOut):
    program = "./test_routemap_build"


CASES = [
    "ahead: a map that is not there denies",
    "ahead: a callback finds a map the same commit makes, and one it calls",
    "ahead: a callback finds a clause as the commit changes it",
    "ahead: a callback finds an entry that the commit adds",
    "ahead: a callback does not find a map that the commit deletes",
    "entry: the clauses of an entry decide",
    "entry: it has its description",
    "entry: the map and the entries beside a changed one stay",
    "entry: a changed one keeps what was counted",
    "entry: without its match it takes every route",
    "entry: a changed action decides",
    "entry: a goto goes to the entry it names",
    "entry: next goes to the one behind it",
    "entry: without a policy the map ends at it",
    "entry: the entries stand in the order of their sequences",
    "entry: the map walks its entries when that is asked for",
    "entry: and reads its index again",
    "entry: a map without entries is there and denies",
    "entry: a deleted map is gone",
    "value: one that the rule does not take is refused",
    "value: what mgmtd committed meanwhile is taken with it",
    "value: its entry never matches, the others do",
    "value: with another one the entry matches",
]

for case in CASES:
    TestRoutemapBuild.okfail(case)
