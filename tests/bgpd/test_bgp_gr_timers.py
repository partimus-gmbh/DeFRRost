# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpGrTimers(frrtest.TestMultiOut):
    program = "./test_bgp_gr_timers"


for timer in [
    "selection deferral timer",
    "route selection timer",
    "tier-2 selection deferral timer",
]:
    TestBgpGrTimers.okfail("%s: armed" % timer)
    TestBgpGrTimers.okfail("%s: not scheduled after the end of the instance" % timer)
    TestBgpGrTimers.okfail("%s: its argument is freed" % timer)

TestBgpGrTimers.okfail("two instances: the end of the other one leaves the timer")

for timer in ["restart timer", "long-lived stale timer"]:
    TestBgpGrTimers.okfail("configured neighbor, %s: waits" % timer)
    TestBgpGrTimers.okfail("configured neighbor, %s: stays, and waits no more" % timer)

for timer in ["restart timer", "long-lived stale timer"]:
    TestBgpGrTimers.okfail("neighbor of a range, %s: waits" % timer)
    TestBgpGrTimers.okfail(
        "neighbor of a range, %s: goes with the end of the wait" % timer
    )
