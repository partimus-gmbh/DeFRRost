# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelDynamicApply(frrtest.TestMultiOut):
    program = "./test_bgp_model_dynamic_apply"


# the cases of test_bgp_model_dynamic_apply.c, in the order it runs them
CASES = [
    "ranges: a tree with a range is taken",
    "ranges: the range is in the instance's table",
    "ranges: the limit is the default",
    "ranges: two more ranges, in the order of the table",
    "ranges: the limit is the tree's",
    "ranges: a range removed and one moved to another group",
    "ranges: the password of the group is the ranges'",
    "ranges: a changed password of the group",
    "ranges: the password of the group removed",
    "ranges: the container removed",
    "ranges: the limit is the default again",
    "cold start: the instance ends with the tree",
    "cold start: the table equals the live change's",
    "cold start: the limit equals the live change's",
    "make: a tree with a range is taken",
    "make: a connection from the range makes a peer",
    "make: the peer is a dynamic neighbor",
    "make: the peer is a member of the range's group",
    "make: the peer has the group's remote-as",
    "make: the peer has the group's description",
    "make: the peer has the timers of neighbor-defaults",
    "make: the peer has the family the group resolves",
    "make: the peer has no session action pending",
    "make: the peer is counted",
    "make: an IPv6 connection from the range makes a peer",
    "make: no peer from outside the ranges",
    "make: the deleted peers give their places back",
    "make: at the limit no peer is made",
    "make: a disabled group makes no peer",
    "make: a view with a range is taken",
    "make: the view makes the peer of its range",
    "live: a range removed removes its dynamic neighbors",
    "live: a range narrowed removes the neighbors it no longer covers",
    "live: a range moved to another group removes its neighbors",
    "live: a wider range of the same group keeps the neighbors",
    "live: a setting of the group and of neighbor-defaults reaches the neighbors",
    "live: a disabled group shuts its neighbors down",
    "live: a limit lowered below the count keeps the neighbors",
    "live: a configured neighbor at a dynamic neighbor's address takes it",
    "live: a neighbor of a view at a dynamic neighbor's address takes it",
    "live: a changed remote-as of the group removes its neighbors",
    "live: a password of the group reaches its neighbors and its ranges",
]

for case in CASES:
    TestBgpModelDynamicApply.okfail(case)
