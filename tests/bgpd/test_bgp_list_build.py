# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpListBuild(frrtest.TestMultiOut):
    program = "./test_bgp_list_build"


KINDS = [
    "an AS path list",
    "a community list",
    "a large community list",
    "an extended community list",
    "an alias",
]

for what in ["makes", "changes", "deletes"]:
    for kind in KINDS:
        TestBgpListBuild.okfail(
            "ahead: a callback finds %s as the commit %s it" % (kind, what)
        )

CASES = [
    "step: two lists that a commit makes",
    "step: two lists that a commit changes",
    "step: two lists that a commit deletes",
    "step: a map with a modifier is told of a community list",
    "step: a map with a modifier is told of a large community list",
    "step: a map with a modifier is told of an extended community list",
    "alias: a community and a large community",
    "alias: three names that change places in one commit",
    "alias: a text made before the commit is made anew",
    "alias: a name goes to another community, one goes",
    "alias: the last ones go",
    "exclude: a list that is not there takes nothing out",
    "exclude: the list comes behind the map",
    "exclude: the list changes",
    "exclude: the list goes",
    "exclude: the list comes again",
    "exclude: the map and the list go in one commit",
    "hold: a name that nothing defines has an object",
    "hold: a list that comes, goes, comes again and goes is one object",
    "hold: the object says whether the list is there",
    "hold: a user takes another list",
    "hold: the object goes with its last user",
    "rule: a match holds its list",
    "rule: a set holds its list",
    "rule: no object is left behind the last map and list",
]

for case in CASES:
    TestBgpListBuild.okfail(case)

TestBgpListBuild.exit_cleanly()
