# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpShowVrfs(frrtest.TestMultiOut):
    program = "./test_bgp_show_vrfs"


CASES = [
    "no link before the first update",
    "a few tenants",
    "each of a few has its link",
    "the show has a few",
    "a few: each instance is asked once",
    "many tenants",
    "each of many has its link",
    "the show has many",
    "many: each instance is asked once",
    "the list has many",
    "the list asks no instance",
    "a VRF is found among many links by its name",
    "an update without half of the links",
    "an update without any",
    "no link at the end",
]

for case in CASES:
    TestBgpShowVrfs.okfail(case)
