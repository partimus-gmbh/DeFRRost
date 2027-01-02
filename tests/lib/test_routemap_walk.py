# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestRoutemapWalk(frrtest.TestMultiOut):
    program = "./test_routemap_walk"


TestRoutemapWalk.okfail(
    "a map that calls itself ends at the same depth for every route"
)
TestRoutemapWalk.okfail("an entry that was asked and does not match is counted")
TestRoutemapWalk.okfail("an entry that the index left out is not counted")
TestRoutemapWalk.okfail("the entry that decides is counted once")
TestRoutemapWalk.okfail("an entry behind it is not counted")
TestRoutemapWalk.okfail(
    "the index after a change is the one that is built from the map and its lists"
)
TestRoutemapWalk.okfail(
    "one change of a list or of the map does not build the index again"
)
TestRoutemapWalk.okfail(
    "many changes between two walks correct the index or drop it, both were seen"
)
TestRoutemapWalk.okfail("a list that arrives whole drops the index for one build")
TestRoutemapWalk.okfail(
    "65, 200, 1000 and 5000 prefixes of a list of 10000 correct the index"
)
TestRoutemapWalk.okfail("most prefixes of a list that go drop the index")
TestRoutemapWalk.okfail(
    "the index has every prefix of the list on both sides of the bound"
)
for what in (
    "every map, a match that is false for other routes",
    "every map, a match that ignores other routes",
    "every three changes",
):
    for kind in ("IPv4", "IPv6", "VPN", "EVPN", "FlowSpec"):
        for index in ("on", "off"):
            for difference in (
                "the verdict",
                "the deciding sequence",
                "the sets that ran",
                "each entry asked once, in order, left out only where its list does not match",
            ):
                TestRoutemapWalk.okfail(
                    "{}, {}, index {}: {}".format(what, kind, index, difference)
                )
TestRoutemapWalk.exit_cleanly()
