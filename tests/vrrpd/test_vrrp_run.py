# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestVrrpRun(frrtest.TestMultiOut):
    program = "./test_vrrp_run"


for case in [
    "a goodbye goes only at HELD, and only from a router that was on the air",
    "on the air is a master alone, and from OPEN on",
    "the announcements go once for each OPEN",
    "zebra hears each change of the role",
    "zebra hears an answer to each word that takes the role",
    "the last word ends the run, and nothing else does",
    "behind the last word nothing happens",
    "every state was reached",
]:
    TestVrrpRun.okfail(case)
