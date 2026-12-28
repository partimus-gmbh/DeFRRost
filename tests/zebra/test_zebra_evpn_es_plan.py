# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnEsPlan(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_es_plan"


# the checks of the program, in the order it runs them
CASES = [
    "case: two entries, two bonds",
    "case: they swap their interfaces: two detaches, two attaches",
    "case: they swap their names: no step",
    "case: a new bond of the same name: detached and attached",
    "case: another kind of device under the name: detached",
    "case: another mode: one step",
    "case: an entry without an interface: detached",
    "case: a port of a bridge that is closed: attached",
    "case: it becomes all-active: detached",
    "case: no entry and no segment: no step",
    "lists: five ESIs, each in either list or in both",
    "holds: no device in a bridge is left open by an entry that closes it",
    "holds: what has a segment is closed by the segment",
    "holds: not for all-active, nor without a bridge, nor a VXLAN device",
    "an entry that names none",
    "an entry that names a bond",
    "an entry that names a port of a bridge",
    "an entry that names an uplink",
    "an entry that names a port whose VLAN device is in a bridge",
    "an entry that names a member of a bond in a bridge",
    "an entry that names a member of a bond that an entry closes",
    "an entry that names a member of a bond in no bridge",
    "an entry that names a VLAN device in a bridge",
    "an entry that names a VXLAN device in a bridge",
    "an entry that names a bridge",
    "a commit or a message: a port that is closed before and behind it is never open",
    "a commit or a message: a new hold is there in front of the first step",
    "a commit or a message: each port is closed by the one thing that has to",
    "case: a port that gets a segment keeps its link",
    "states, each entry with a port for it is attached there, and nothing else is",
    "states, a second run has no step",
    "states, no ESI is ever at two ports, no port has two, all detaches come first",
    "states, a segment that stays is left alone, but for changed settings",
    "states, the way there makes no difference",
    "states, the state says attached where the segment is, and why it is not",
    "two events, each entry with a port for it is attached there, and nothing else is",
    "two events, a second run has no step",
    "two events, no ESI is ever at two ports, no port has two, all detaches come first",
    "two events, a segment that stays is left alone, but for changed settings",
    "two events, the way there makes no difference",
    "two events, the state says attached where the segment is, and why it is not",
    "a step that did not take place, the next run has it again",
]

for case in CASES:
    TestZebraEvpnEsPlan.okfail(case)
