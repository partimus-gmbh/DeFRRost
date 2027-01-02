# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIfState(frrtest.TestMultiOut):
    program = "./test_if_state"


for name in ("eth0", "o'neil", 'say"hi"', 'it\'s"x"'):
    for case in (
        "it is there",
        "its state",
        "a number",
        "an MTU",
        "another VRF",
        "it goes",
    ):
        TestIfState.okfail(f"{name}: {case}")
TestIfState.exit_cleanly()
