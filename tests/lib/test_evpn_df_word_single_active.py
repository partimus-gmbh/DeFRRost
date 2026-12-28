# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnDfWordSingleActive(frrtest.TestMultiOut):
    program = "./test_evpn_df_word_single_active"


# The lines are matched in the order the program prints them.
for kind in (
    "the peer wins",
    "there is no peer",
):
    TestEvpnDfWordSingleActive.okfail(kind + ": every event and every second event")
TestEvpnDfWordSingleActive.exit_cleanly()
