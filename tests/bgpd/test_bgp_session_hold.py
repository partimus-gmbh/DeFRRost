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
    "the incoming connection in OpenSent carries the shutdown's Cease",
    "one decision, the same Cease on each connection once",
    "a removal tells each connection once",
    "a silent shutdown of the instance governs a removed neighbor",
    "a neighbor down before and after gets nothing and keeps its diagnostic",
    "the release's reason stays, never established",
    "the release's reason stays, established before",
    "a family removed in OpenConfirm resets the session",
    "a family change stops an incoming connection that will send the old ones",
]:
    TestBgpSessionHold.okfail("session hold, %s" % case)
