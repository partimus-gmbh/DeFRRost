# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnDfWordSingleActiveWins(frrtest.TestMultiOut):
    program = "./test_evpn_df_word_single_active_wins"


# The lines are matched in the order the program prints them.
for kind in ("this node wins",):
    TestEvpnDfWordSingleActiveWins.okfail(kind + ": every event and every second event")
TestEvpnDfWordSingleActiveWins.exit_cleanly()
