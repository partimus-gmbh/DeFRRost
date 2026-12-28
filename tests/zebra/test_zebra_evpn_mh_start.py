# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhStart(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_start"


# the checks of the program, in the order it runs them
CASES = [
    "by hand",
    "every event in every state",
    "fault: a new node is taken for an old one",
    "fault: a new zebra takes the node for new",
    "fault: the word of bgpd ends no hold",
    "fault: a word that is taken back begins a hold",
    "fault: a hold without a word never ends",
    "fault: the time runs while no uplink is there",
    "fault: each question begins the time anew",
    "fault: the ports open with the uplinks",
    "fault: an uplink that is none any more begins a hold",
    "fault: such an uplink ends the hold of a new node",
    "fault: the mark comes in the hold",
    "fault: the mark stays while no uplink is there",
    "fault: a verdict before all is read",
    "fault: nobody comes back at the limit",
    "fault: the ports go down before the mark goes",
    "fault: the mark comes before the ports are up",
    "fault: only the first segment is asked for a mark",
    "fault: an old mark ends a hold for the uplinks",
    "fault: a verdict before the delay is read",
    "fault: a node that serves waits for the delay",
    "fault: the mark comes though a link is not up yet",
    "fault: nobody looks when the last link is up",
    "fault: a mark that was refused counts as put",
    "fault: a mark that stayed counts as taken",
    "fault: a mark that stays keeps the port up",
    "fault: the mark of a segment that comes later is left",
    "fault: a mark that was not put delays the removal of another",
    "fault: a removal that was refused leaves the mark as known",
]

for case in CASES:
    TestZebraEvpnMhStart.okfail(case)

TestZebraEvpnMhStart.exit_cleanly()
