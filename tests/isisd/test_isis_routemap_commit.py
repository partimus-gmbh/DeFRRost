# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisRoutemapCommit(frrtest.TestMultiOut):
    program = "./test_isis_routemap_commit"


CASES = [
    "a map that isisd does not use can set each metric of bgpd",
    "a map that a redistribution names can set none of them",
    "a map with a metric of bgpd stands beside one that isisd uses",
    "a map that one in use calls can not set a metric of bgpd",
    "a map that one without a use calls can set a metric of bgpd",
    "a commit of a map with a metric of bgpd alone is applied",
    "its entry never matches in isisd",
    "a redistribution can not name it later",
    "nor name a map that calls it",
    "a change of another map is taken beside it",
    "a snapshot in which isisd uses it is taken",
]

for case in CASES:
    TestIsisRoutemapCommit.okfail(case)
TestIsisRoutemapCommit.exit_cleanly()
