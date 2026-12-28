# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnDfWordAllActive(frrtest.TestMultiOut):
    program = "./test_evpn_df_word_all_active"


# The lines are matched in the order the program prints them.
for kind in (
    "the peer wins",
    "this node wins",
    "there is no peer",
):
    TestEvpnDfWordAllActive.okfail(kind + ": every event and every second event")
TestEvpnDfWordAllActive.exit_cleanly()
