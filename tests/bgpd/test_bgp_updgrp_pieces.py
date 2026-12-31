# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpUpdgrpPieces(frrtest.TestMultiOut):
    program = "./test_bgp_updgrp_pieces"


# The cases in the order the program prints them.
for case in [
    "other events have their turn while all sessions come up",
    "a change on the way goes out at once",
    "routes are packed on the way and a change does not wait",
    "a withdrawn route takes along what waits for more",
    "a neighbor leaves in the middle",
    "a neighbor moves to another group in the middle",
    "EoRR is behind the last route",
    "two subgroups merge behind the walk",
    "the first EVPN routes are out behind the last packet",
    "the mark in the two tables of labeled unicast",
    "the mark in the tables of the RDs",
    "an own address comes and goes between the pieces, VPN",
    "an own address comes and goes between the pieces, labeled unicast",
    "the stored routes of a neighbor are read while it is owed the table",
]:
    TestBgpUpdgrpPieces.okfail("table in pieces, " + case)
