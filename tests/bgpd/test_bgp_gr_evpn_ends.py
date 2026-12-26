# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpGrEvpnEnds(frrtest.TestMultiOut):
    program = "./test_bgp_gr_evpn_ends"


# The cases in the order the program prints them.
for case in [
    "a table ends in every order, no neighbor, a late L3VNI",
    "a table ends in every order, a neighbor, a late L3VNI",
    "a table ends in every order, a neighbor, a late L3VNI, fib suppress",
    "tables end in every order",
    "tables end in every order, deferred routes",
    "tables end in every order, fib suppress",
    "tables end in every order, deferred routes, fib suppress",
    "tables end in every order, a question of default",
    "tables end in every order, a question of default, deferred routes",
    "tables end in every order, a question of default, fib suppress",
    "tables end in every order, a question of default, deferred routes, fib suppress",
    "tables end in every order, a question of RED",
    "tables end in every order, a question of RED, deferred routes",
    "tables end in every order, a question of RED, fib suppress",
    "tables end in every order, a question of RED, deferred routes, fib suppress",
    "tables end in every order, a question of default, a question of RED",
    "tables end in every order, a question of default, a question of RED, deferred routes",
    "tables end in every order, a question of default, a question of RED, fib suppress",
    "tables end in every order, a question of default, a question of RED, deferred routes, fib suppress",
]:
    TestBgpGrEvpnEnds.okfail("gr evpn wait, %s" % case)
