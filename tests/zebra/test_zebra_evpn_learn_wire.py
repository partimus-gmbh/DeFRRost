# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnLearnWire(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_learn_wire"


# the cases of test_zebra_evpn_learn_wire.c, in the order it runs them
CASES = [
    "start: no host",
    "move: the host is where its row is",
    "move: it goes with its row",
    "move: it is in the other bridge when it speaks there",
    "move: the case ran to its end",
    "other bridge: a row of br2 is no host of br1",
    "other bridge: the row's own message has it",
    "other bridge: a row of br1 that goes ends no host of br2",
    "other bridge: the case ran to its end",
    "no bridge yet: a row on such a port is no host",
    "no bridge yet: the row's own message has it",
    "no bridge yet: the case ran to its end",
    "no bridge named: it is no host",
    "no bridge named: its end ends no host",
    "no bridge named: the case ran to its end",
    "end of a port: its host ends with it",
    "end of a port: no row brings it back",
    "end of a port: the case ran to its end",
    "same number: the new device has no host",
    "same number: a row of the old one is no host of it",
    "same number: a host that speaks there is",
    "same number: the case ran to its end",
    "other port: a row that goes there ends no host here",
    "other port: its own row that goes does",
    "other port: the case ran to its end",
    "new name: a host whose row ends goes at once",
    "new name: and it stays away",
    "new name: it is back under this name",
    "new name: the case ran to its end",
    "left row: the MAC stays with the other node",
    "left row: its owner is asked",
    "left row: the case ran to its end",
    "VXLAN port: a row of br1 on the port of br2 is looked at in br1",
    "VXLAN port: the case ran to its end",
    "work: the host is there",
    "work: a row asks for one domain and one MAC",
    "work: one that goes too",
    "work: the case ran to its end",
    "group: the device has it",
    "group: another one that goes is not its",
    "group: it goes with its row",
    "group: it stays when the device leaves its bridge",
    "group: it goes with its row outside of a bridge",
    "group: one that comes outside of a bridge is there",
    "group: and in the bridge again",
    "group: it goes in a bridge that is not known yet",
    "group: one that comes there is there",
    "group: the case ran to its end",
]

for case in CASES:
    TestZebraEvpnLearnWire.okfail(case)

TestZebraEvpnLearnWire.onesimple("end.")
