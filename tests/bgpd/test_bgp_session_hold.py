# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpSessionHold(frrtest.TestMultiOut):
    program = "./test_bgp_session_hold"


# The cases in the order the program prints them.
for case in [
    "without a hold the shutdown acts at once",
    "a held shutdown is one Cease at the release",
    "a held flag reset is one Cease at the release",
    "a held reset is one stop at the release",
    "a held safe reset is one stop at the release",
    "a held notification is sent at the release, none where none may go",
    "a held end of a shutdown is one start at the release",
    "a held connect timer is one start at the release",
    "a held instance shutdown is one Cease or stop per peer",
    "a held silent instance shutdown is one stop per peer",
    "the higher action wins, one Cease",
    "the plan's text",
    "the plan's reason",
    "a setter beyond the plan is carried out",
    "nothing recorded, nothing done",
    "a peer deleted while held gets nothing",
    "nested holds act at the outer release",
    "each hold acts at its own release",
    "a scoped hold is released on return",
]:
    TestBgpSessionHold.okfail("session hold, %s" % case)
