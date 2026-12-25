# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestProfileShow(frrtest.TestMultiOut):
    program = "./test_profile_show"


CASES = [
    "empty: the leaves below non-presence containers, traditional",
    "empty: the leaves below non-presence containers, datacenter",
    "empty: the containers made for them are defaults",
    "empty: the default case of a choice, not the other",
    "empty: no leaf under a when that is false, on a leaf or a container",
    "empty: nothing in a presence container that is not there",
    "empty: no container without a profile leaf",
    "lists: every entry of nested lists, traditional",
    "lists: every entry of nested lists, datacenter",
    "grouping: the leaf under both of its paths",
    "set: a leaf set to another value stays set",
    "set: a leaf set to the profile's value stays set",
    "set: a container with a set leaf is no default",
    "when: a when that is true shows the leaf and the container",
    "presence: the leaves of a presence container that is there",
    "choice: the case that has data, not the default case",
    "tree: the tree given does not change",
    "tree: what is configured prints the same",
    "tree: a diff against the tree sees no added node",
    "part: the leaves below the entry and its parents",
    "part: no entry that is not in the copy",
    "part: nothing at the top beside a copy without parents",
    "profile: the profile a configuration holds",
    "profile: traditional for a configuration without the leaf",
]

for case in CASES:
    TestProfileShow.okfail(case)
