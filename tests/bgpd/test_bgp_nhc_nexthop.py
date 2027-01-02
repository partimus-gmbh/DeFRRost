# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 Robin Christ for partimus GmbH
import frrtest


class TestBgpNhcNexthop(frrtest.TestMultiOut):
    program = "./test_bgp_nhc_nexthop"


TestBgpNhcNexthop.okfail("NHC next hop agrees with the sent next hop:")
