# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnInst(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_inst"


# the cases of test_zebra_evpn_inst.c, in the order it runs them
CASES = [
    "step: a declare on an absent key makes",
    "step: the same declare again does nothing",
    "step: a new tenant withdraws a live key, retires and makes",
    "step: a new VNI with the same tenant retires and makes",
    "step: a new VNI and a new tenant retire and make once",
    "step: an undeclare withdraws a live key and retires",
    "step: a realize rebinds and keeps the binding",
    "step: the domain on with the key bound announces",
    "step: a lost binding withdraws",
    "step: a replay announces a live key",
    "step: a replay of a key that is not live does nothing",
    "step: on an absent key the domain changes only its bit",
    "step: on an absent key a bind does nothing",
    "step: an L3 key's new L3VNI retires and makes",
    "step: every cell of an L2 key",
    "step: every cell of an L3 key",
    "step: every sequence of up to six events of an L2 key",
    "step: every sequence of up to six events of an L3 key",
    "plan: a VNI moved from a vpls to a vrf entry retires before it makes",
    "plan: a Linux VRF change rebinds, the incarnations stay",
    "plan: every withdraw and retire before every make and rebind",
    "plan: per VNI, every withdraw and retire of it before every make of it",
    "plan: each key's actions are the step's for the key's events",
    "plan: from an inventory to itself, nothing",
    "plan: no announce, and no rebind beside a make",
    "plan: each made key the next counter value, every other key its value",
    "plan: the counter across an empty inventory and back",
    "plan: the actions read the same after both inventories are overwritten",
    "plan: every case, those with two keys of one VNI among them",
    "a VRF is usable with all of its four facts alone",
    "binding: every world from nothing",
    "binding: every event in every world",
    "binding: every sequence of two events",
    "binding: every world to every world in one run",
    "binding: the domain renamed ends each instance and starts another",
    "L2: a Linux VRF alone keeps an incarnation, a fixed value and a key do not",
    "L2: every world to every world in one run",
    "L2: every world to every world, no tenant and Linux VRFs among them",
    "L2: a carrier is another one, its VNI's run and the run of all, any selection asked for",
    "L2: missing instances start under the selection held, by the run of all and of their VNI",
    "L2: with no selection asked for, and while zebra ends, all end and none starts",
    "L2: another incarnation, selection or device alone is another instance",
    "L2: flooding or the subnets alone change no instance",
    "L2: of two entries with one VNI the first by its key has it, an L3 entry none",
    "VLAN: every message on a VLAN that is blocked and one that is not",
    "VLAN: every sequence of six messages, the last that says it counts",
    "VLAN reference: every event on every state",
    "VLAN reference: every sequence of eight events counts the device once at most",
    "message: a name is of the entry that has all its parts, and of no other",
]

for case in CASES:
    TestZebraEvpnInst.okfail(case)
