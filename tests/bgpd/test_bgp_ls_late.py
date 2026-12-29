# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpLsLate(frrtest.TestMultiOut):
    program = "./test_bgp_ls_late"


for case in [
    "a neighbor in link-state: bgpd is registered",
    "a node of the IGP: one route",
    "the last neighbor gone: no registration, no route",
    "an update that was on its way: no route",
    "an update that was on its way: nothing in the database",
    "a new node that was on its way: no route",
    "a new node that was on its way: nothing in the database",
    "a neighbor again: registered, with no route of before",
    "the node in the answer to the new registration: one route",
]:
    TestBgpLsLate.okfail(case)
