# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestLdpSessionWrite(frrtest.TestMultiOut):
    program = "./test_ldp_session_write"


for name in [
    "no neighbor, closed when all is sent",
    "no neighbor, the rest waits for room",
    "no neighbor, a write error closes it",
    "session, all is sent",
    "session, the rest waits for room",
    "session, the rest is sent when there is room",
    "session, a write error closes it",
    "session, a write error with more to send closes it",
]:
    TestLdpSessionWrite.okfail(name)
