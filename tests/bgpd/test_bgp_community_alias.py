# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestBgpCommunityAlias(frrtest.TestMultiOut):
    program = "./test_bgp_community_alias"


for case in (
    "a community and a large community",
    "three names that change places in one commit",
    "a text made before the commit is made anew",
    "a commit without an alias leaves the texts",
    "a name goes to another community, one goes",
    "the last ones go",
):
    TestBgpCommunityAlias.okfail(case)
TestBgpCommunityAlias.exit_cleanly()
