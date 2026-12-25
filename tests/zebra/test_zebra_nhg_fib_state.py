# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraNhgFibState(frrtest.TestMultiOut):
    program = "./test_zebra_nhg_fib_state"


TestZebraNhgFibState.okfail("every event in every state")
TestZebraNhgFibState.okfail("every two events in every state")
TestZebraNhgFibState.okfail("a request names ids, weights and requests")
TestZebraNhgFibState.okfail("what is left of a request is known")
TestZebraNhgFibState.okfail("a group that went and came again does not count as held")
TestZebraNhgFibState.okfail("what is left of a kept group")
TestZebraNhgFibState.okfail("every order of holds on the leaves of a group")
