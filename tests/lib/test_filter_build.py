# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestFilterBuild(frrtest.TestMultiOut):
    program = "./test_filter_build"


CASES = [
    "ahead: a callback finds a prefix list the same commit makes",
    "ahead: a callback finds an access list the same commit makes",
    "ahead: a callback finds a prefix list as the commit changes it",
    "ahead: a callback finds an access list as the commit changes it",
    "ahead: the entry of the same commit stands before the one it had",
    "ahead: a callback does not find a prefix list the same commit deletes",
    "ahead: a callback does not find an access list the same commit deletes",
    "entry: a list has its remark",
    "entry: a changed entry keeps its counters",
    "entry: the other entries are not touched",
    "entry: a remark goes",
    "entry: the entries stand in the order of their sequences",
    "entry: a list without entries is there and permits",
    "entry: a deleted list is gone",
    "refused: an IPv6 prefix in an IPv4 prefix list",
    "refused: an IPv4 prefix in an IPv6 prefix list",
    "refused: neither list is there",
    "fails: the callback ran",
    "fails: the new tree is the running one",
    "fails: the lists are those of the running tree",
    "fails: no transaction is open",
    "fails: the next commit is taken",
    "fails: the next commit has its effect",
]

for case in CASES:
    TestFilterBuild.okfail(case)
