# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnDfRestart(frrtest.TestMultiOut):
    program = "./test_evpn_df_restart"


# The lines are matched in the order the program prints them.
for line in (
    "a restart, in every order",
    "planted: the end of the wait for the table lets the route go",
    "planted: a word holds the route only where it waits for an import",
    "planted: the replay counts only while the table waits",
    "planted: a word that could not be sent is said, whether zebra is there or not",
    "planted: a word in the buffer is taken for one in the socket",
    "planted: the route goes out in front of the words",
    "planted: nobody looks behind the replay",
    "planted: nobody looks behind an import",
    "planted: nobody looks when an EVI goes",
    "planted: nobody looks when the buffer is empty",
    "planted: the End-of-RIB does not wait for what holds the route",
    "planted: nobody asks for the End-of-RIB when the route goes out",
):
    TestEvpnDfRestart.okfail(line)
