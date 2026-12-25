# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnDfTell(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_df_tell"


TestBgpEvpnDfTell.okfail("the log says how things are")
