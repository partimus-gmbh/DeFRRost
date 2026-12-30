# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestVrrpWords(frrtest.TestMultiOut):
    program = "./test_vrrp_words"


for case in [
    "two families of a gateway are one virtual router",
    "one of them ends, the other goes on",
    "a word for a run that is over is nothing",
    "one that does not run is shown beside it with its reason",
    "told of once more it is there once",
    "a new session: what runs is told, what does not is zebra's to say",
    "the virtual router goes with its last run",
    "a gateway of which nothing runs",
    "one with another number is another virtual router",
    "a run takes the place of what did not run",
    "a session with both",
    "an election for both families has the addresses of both",
    "it ends behind the start of one for IPv4: that one keeps its address",
    "an end waits for the last word",
    "and goes on behind it",
    "nothing is left behind the end",
]:
    TestVrrpWords.okfail(case)

TestVrrpWords.onesimple("end.")
