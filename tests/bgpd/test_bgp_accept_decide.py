# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpAcceptDecide(frrtest.TestMultiOut):
    program = "./test_bgp_accept_decide"


TestBgpAcceptDecide.okfail("a live connection ends a graceful restart session")
TestBgpAcceptDecide.okfail("a closed connection leaves a graceful restart session")
TestBgpAcceptDecide.okfail(
    "without graceful restart a live connection goes on to its OPEN"
)
TestBgpAcceptDecide.okfail("a closed connection leaves one that comes up")
TestBgpAcceptDecide.okfail("a closed connection alone is read")
TestBgpAcceptDecide.okfail("every combination of the inputs")
TestBgpAcceptDecide.okfail("two accepts end no session without a restart")
TestBgpAcceptDecide.okfail("the connection of a restart survives the next accept")
TestBgpAcceptDecide.okfail("a closed connection replaces none that was taken")
TestBgpAcceptDecide.okfail("a new connection waits for the end of Clearing alone")
TestBgpAcceptDecide.okfail(
    "a dial waits for an accepted connection that can be the session"
)
TestBgpAcceptDecide.okfail("a dial waits once")
TestBgpAcceptDecide.okfail("the wait of a dial is shorter than its retry")
TestBgpAcceptDecide.okfail("a connection that stays open is not closed")
TestBgpAcceptDecide.okfail("data that waits is no close")
TestBgpAcceptDecide.okfail("a close is seen")
TestBgpAcceptDecide.okfail("a close behind data that waits is seen")
TestBgpAcceptDecide.okfail("a reset is seen")
TestBgpAcceptDecide.okfail("the end of the other direction is seen")
TestBgpAcceptDecide.okfail("no socket is not closed")
