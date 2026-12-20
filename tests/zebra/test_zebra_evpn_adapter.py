# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnAdapter(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_adapter"


# the cases of test_zebra_evpn_adapter.c, in the order it runs them
CASES = [
    "facts: a bound device gives its tuple by kernel index, the FDB VLAN as the bridge looks up",
    "facts: a gap is the first in today's order, an earlier fact is still given",
    "facts: a reset device and a single VXLAN device without its table give no VNI entry, with no lookup",
    "facts: the pull by index finds the device in zebra's namespace, an unknown index gives no device",
    "mark: equal between two answers without a counted change, also over same-value and SVI writes",
    "mark: greater after a detach and reattach, a VLAN changed and back, a VLAN unmapped and mapped again",
    "pull: EVPN off answers its gap whatever instance exists, a VNI without one answers no instance",
    "mark: the EVPN table's setter takes a value only when the effective table changes, also undone",
    "install: without a VXLAN device -1, after the frozen-MAC decision",
    "table: another table's close ends its instance there, the selected instance of its VNI stays, the one binding left",
    "table: another table's close ends its instance with none selected for its VNI, no binding left",
    "access BD: an instance whose device left its bridge and was deleted is named by none",
    "access BD: the end of an instance outside the selected table on the same device leaves the selected one's",
    "access BD: an instance without a device ended by its destructor is named by none",
    "cost: 4000 instances named by 4000 access BDs end within 5 s",
    "device: its delete ends an instance outside the selected table, with no VNI delete",
    "device: its delete ends the instances of both tables, one VNI delete",
    "subnets: the delete of a device both tables' instances use deletes their shared prefix once",
    "device: a VNI removed from a single VXLAN device ends its instance outside the selected table, the other VNI's stay",
    "hook: a traditional device freed with no delete before ends the instances of both tables",
    "kernel: a traditional device freed with no delete before ends its selected instance",
    "kernel: that end asks the kernel for nothing",
    "kernel: a single VXLAN device freed ends its instance inside its VNI table's end, its VTEP delete queued",
    "type: a VXLAN device given another type ends its instance, the VXLAN type back makes none",
    "cost: a single VXLAN device of 4000 VNIs with 4000 instances is deleted within 5 s",
    "free walk: an ended SVI leaves every binding in every table",
    "free walk: an ended bridge leaves every binding in every table, the mark greater",
    "free walk: an L3 binding loses its ended VXLAN device",
]

for case in CASES:
    TestZebraEvpnAdapter.okfail(case)

TestZebraEvpnAdapter.onesimple("end.")
