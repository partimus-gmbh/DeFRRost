# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpDampEnd(frrtest.TestMultiOut):
    program = "./test_bgp_damp_end"


# The cases in the order the program prints them.
for owner in ["the instance", "the neighbor"]:
    for state in ["a flap known", "suppressed", "history"]:
        for leave in [
            "removed when selected",
            "removed after it lost the selection",
            "reaped at once",
        ]:
            # the end of a session leaves history where it is
            if state == "history" and leave != "reaped at once":
                continue
            for between in [
                "nothing",
                "the reuse timer",
                "the clear",
                "dampening off",
                "other parameters",
            ]:
                TestBgpDampEnd.okfail(
                    "dampening's end, %s's dampening, %s, %s, %s"
                    % (owner, state, leave, between)
                )

for case in [
    "a suppressed path withdrawn",
    "a suppressed path announced",
    "a flap known, withdrawn",
    "a flap known, announced",
]:
    TestBgpDampEnd.okfail("dampening's end, a neighbor's own dampening, " + case)
