# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelListRules(frrtest.TestMultiOut):
    program = "./test_bgp_model_list_rules"


KINDS = [
    "as-path-list",
    "expanded community-list",
    "standard community-list",
    "standard large-community-list",
    "standard extended-community-list",
]
for kind in KINDS:
    for case in [
        "thousands of entries are taken in time",
        "the first repeated entry is named",
        "another action and another list repeat nothing",
        "an entry bgpd does not read is named before a later repeat",
    ]:
        TestBgpModelListRules.okfail(f"{kind}: {case}")
    if kind == "standard community-list":
        TestBgpModelListRules.okfail(
            f"{kind}: a value written in another way is a repeat"
        )
TestBgpModelListRules.okfail("aliases: thousands of each are taken in time")
TestBgpModelListRules.okfail("aliases: the first name of both lists is refused")
