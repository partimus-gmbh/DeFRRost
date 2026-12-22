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
    "mark: the EVPN table's setter takes a value only when the selection changes, also undone",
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
    "kernel: a single VXLAN device freed ends its instance before its VNI table, asking the kernel for nothing",
    "type: a VXLAN device given another type ends its instance, the VXLAN type back makes none",
    "bridge: a bridge made and deleted leaves no VLAN table behind",
    "bridge: a bridge renamed while down, then deleted, leaves no VLAN table behind",
    "kind: a deleted bridge or single VXLAN device frees its table",
    "kind: one renamed while down frees its table with its old name",
    "kind: one whose interface is configured is reset without its table, made again it has a new one",
    "kind: one freed with no delete before frees its table",
    "kind: a bridge that stays a bridge keeps its VLAN table and its VLANs",
    "kind: a bridge given another kind frees its VLAN table and ends its access BDs, its port has no bridge",
    "kind: the same when the other kind comes with another index",
    "kind: a bridge at the name and index of an ip6gre device has a VLAN table of its own",
    "kind: renamed while down and deleted it leaves no VLAN table behind",
    "kind: after every change of kind the new kind's part has its own facts only",
    "kind: after every change of kind only a bridge has a table",
    "kind: a delete after every change of kind leaves nothing behind",
    "kind: a bridge deleted while up and deleted again frees its VLAN table once",
    "cost: a single VXLAN device of 4000 VNIs with 4000 instances is deleted within 5 s",
    "free walk: an ended SVI leaves every binding in every table",
    "free walk: an ended bridge leaves every binding in every table, the mark greater",
    "free walk: an L3 binding loses its ended VXLAN device",
    "type: a single VXLAN device given another type keeps no single-device kind without its VNI table",
    "type: a single VXLAN device given the VXLAN type back and up makes no instance",
    "type: a traditional VXLAN device given another type claims its VNI no more",
    "mark: greater when an unmapped VLAN is mapped again to the same VLAN",
    "mark: greater when the bridge's VLAN filtering changes, also changed and back between two pulls",
    "mark: greater when the bridge's link goes and comes, also both between two pulls",
    "bgpd: the end of an instance outside the selected table sends no ES-EVI delete",
    "bgpd: its access bridge domain's release sends no ES-EVI delete either",
    "bgpd: the end of an instance outside the selected table sends no prefix delete",
    "requests: a class without a result function is refused",
    "mark: greater for an instance kept while EVPN went off and on in the default VRF, also between two pulls",
    "mark: greater when EVPN goes off to no EVPN VRF and on again in the default VRF",
    "record: a port made before its bridge is unseen, the bridge's make binds it with the same number",
    "record: an unseen port whose master index has an unknown delete stays lost through a make there",
    "record: an up rename keeps the incarnation and takes the name, zebra's old struct keeps the index",
    "record: a delete under a name zebra does not know ends the record of its index",
    "record: a delete and remake at one index gives a greater incarnation and a new number",
    "record: a move between bridges is an attachment change, a new number, the same incarnation",
    "record: a move into a VRF takes the VRF branch, the record bound to the VRF device's",
    "record: AF_BRIDGE, AF_INET6 and queued update contexts change no record, each counted by family",
    "record: a result context of zebra's own write does not reach the intake",
    "record: a dump NEW then an identical live NEW keeps madeAtStartup and is unchanged",
    "record: start dump contexts then an older live delete and remake give two incarnations",
    "record: the intake alone changes no queue, request, binding or interface",
    "cost: one master with 4000 waiting ports visits 4000 at its make, within 5 s",
    "cost: 4000 ports on 4000 distinct masters visit 4000 in all, within 5 s",
    "text: a device that comes up has one line with its flags, up and running, another one than before",
    "text: the counters of classes and changes are the ones of the records",
    "text: so are the counters of families and of unseen masters",
    "facts: a VXLAN device's are in its record and in both outputs",
    "facts: a change counts under each changed fact and no other",
    "facts: a single VXLAN device shows no VNI and its IPv6 source",
    "facts: a message that says none of them leaves unknown in both outputs",
    "facts: a device shows its kind's only: a bridge its filtering, a VLAN device its id",
    "facts: a bridge whose message does not say its filtering shows unknown, not false",
    "record: after terminate no record is left and a context is refused, twice changes nothing",
]

for case in CASES:
    TestZebraEvpnAdapter.okfail(case)

TestZebraEvpnAdapter.onesimple("end.")
