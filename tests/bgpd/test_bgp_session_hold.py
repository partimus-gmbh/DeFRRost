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
    "a neighbor down before and after gets nothing and keeps the setters' cause while down",
    "a neighbor never up, down before and after, keeps its last reset",
    "the release's reason stays, never established",
    "the release's reason stays, established before",
    "a family removed in OpenConfirm resets the session",
    "a family change stops an incoming connection that will send the old ones",
    "one inbound replay per family at the release",
    "an inbound change without refresh resets",
    "an inbound change held without refresh is one reset",
    "an inbound change in a family not negotiated resets nothing",
    "an inbound change held in a family not negotiated resets nothing",
    "an inbound change of unicast reaches a session of labeled unicast",
    "storage of a dormant unicast does not reset labeled unicast",
    "a paths limit removed and set again is one UNSET and one SET",
    "a paths limit set twice is one SET",
    "a paths limit of a family not negotiated sends nothing",
    "a paths limit of a family not active sends nothing",
    "a paths limit of a family not negotiated, held, sends nothing",
    "a paths limit of a family not active, held, sends nothing",
    "an activation and its paths limit are sent from the final families",
    "the limit check waits for the end of the replay from storage",
    "a limit changed during a replay is checked at the replay's end",
    "a cancelled replay of unicast ends the wait of the limit check",
    "a cancelled replay of labeled unicast ends the wait of the limit check",
    "an EVPN route its RD admits is not counted as rejected",
    "an EVPN route its label's VNI admits is not counted as rejected",
    "a route counted in the RIB is not counted again as rejected",
    "a limit check without a replay runs at the release",
    "a cleared overflow starts the session at the release",
    "only the overflowing family's limit ends the overflow",
    "a paths limit committed resets the incoming connection in OpenSent",
    "a paths limit committed in OpenConfirm resets both connections",
    "unreachability alone is a family of the session",
    "an attribute list change held is one ROUTE-REFRESH per family",
    "each attribute list command is one ROUTE-REFRESH per family",
    "an attribute list change toward a peer without refresh is one reset",
    "a reset for a family not negotiated does not happen",
    "a limit check after a replay that ended at once waits for nothing",
    "the extended next hop's outbound change is the family's one",
]:
    TestBgpSessionHold.okfail("session hold, %s" % case)
