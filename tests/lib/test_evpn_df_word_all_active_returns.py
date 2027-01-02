# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnDfWordAllActiveReturns(frrtest.TestMultiOut):
    program = "./test_evpn_df_word_all_active_returns"


# The lines are matched in the order the program prints them.
for kind in (
    "this node leaves the role to the peer in charge when it comes back",
    "this node comes back and there is no peer",
):
    TestEvpnDfWordAllActiveReturns.okfail(kind + ": every event and every second event")
TestEvpnDfWordAllActiveReturns.exit_cleanly()
