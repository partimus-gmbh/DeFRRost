# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestAsPathAsk(frrtest.TestMultiOut):
    program = "./test_bgp_aspath_ask"


TestAsPathAsk.okfail("every path of up to five members with every set")
TestAsPathAsk.okfail("a segment without members says nothing")
TestAsPathAsk.okfail("long paths by chance with every set")
TestAsPathAsk.okfail("no path, an empty one and no set")
TestAsPathAsk.exit_cleanly()
