# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBfdState(frrtest.TestMultiOut):
    program = "./test_bfd_state"


TestBfdState.okfail("intervals as milliseconds")
TestBfdState.okfail("every kind, holder, state and authentication")
TestBfdState.okfail("the detection mode")
TestBfdState.okfail("the negotiated receive interval and the detection time")
TestBfdState.okfail("the round trip time of the echo samples")
TestBfdState.okfail("the names of the schema")
