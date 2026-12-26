# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestZebraServicesEntry(frrtest.TestMultiOut):
    program = "./test_zebra_services_entry"


TestZebraServicesEntry.okfail(
    "a left filter, the bridge is the SVI: it stays until the configuration is there"
)
TestZebraServicesEntry.okfail(
    "a left filter, the bridge is the SVI: it stays until all filters are read"
)
TestZebraServicesEntry.okfail(
    "a left filter, the bridge is the SVI: then it goes, and the entry is judged"
)
TestZebraServicesEntry.okfail(
    "a left filter, the bridge is the SVI: the entry is judged once"
)
TestZebraServicesEntry.okfail("a left filter, the bridge is the SVI: no entry is left")
TestZebraServicesEntry.okfail(
    "a left filter, the bridge is the SVI: nothing of it is left to know"
)
TestZebraServicesEntry.okfail(
    "a left filter, the SVI is above the bridge: it stays until the configuration is there"
)
TestZebraServicesEntry.okfail(
    "a left filter, the SVI is above the bridge: it stays until all filters are read"
)
TestZebraServicesEntry.okfail(
    "a left filter, the SVI is above the bridge: then it goes, and the entry is judged"
)
TestZebraServicesEntry.okfail(
    "a left filter, the SVI is above the bridge: the entry is judged once"
)
TestZebraServicesEntry.okfail(
    "a left filter, the SVI is above the bridge: no entry is left"
)
TestZebraServicesEntry.okfail(
    "a left filter, the SVI is above the bridge: nothing of it is left to know"
)
TestZebraServicesEntry.okfail(
    "a left filter and an entry: it stays until the configuration is there"
)
TestZebraServicesEntry.okfail(
    "a left filter and an entry: it stays until all filters are read"
)
TestZebraServicesEntry.okfail(
    "a left filter and an entry: then it goes, and the entry is judged"
)
TestZebraServicesEntry.okfail("a left filter and an entry: the entry is judged once")
TestZebraServicesEntry.okfail("a left filter and an entry: no entry is left")
TestZebraServicesEntry.okfail(
    "a left filter and an entry: nothing of it is left to know"
)
TestZebraServicesEntry.okfail(
    "a left filter and an entry in the VLAN: it stays until the configuration is there"
)
TestZebraServicesEntry.okfail(
    "a left filter and an entry in the VLAN: it stays until all filters are read"
)
TestZebraServicesEntry.okfail(
    "a left filter and an entry in the VLAN: then it goes, and the entry is judged"
)
TestZebraServicesEntry.okfail(
    "a left filter and an entry in the VLAN: the entry is judged once"
)
TestZebraServicesEntry.okfail(
    "a left filter and an entry in the VLAN: no entry is left"
)
TestZebraServicesEntry.okfail(
    "a left filter and an entry in the VLAN: nothing of it is left to know"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address: it stays until the configuration is there"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address: it stays until all filters are read"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address: then it goes, and the entry is judged"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address: the entry is judged once"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address: the bridge has the entry of its address"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address: nothing of it is left to know"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address in the VLAN: it stays until the configuration is there"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address in the VLAN: it stays until all filters are read"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address in the VLAN: then it goes, and the entry is judged"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address in the VLAN: the entry is judged once"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address in the VLAN: the bridge has the entry of its address"
)
TestZebraServicesEntry.okfail(
    "a left filter for the bridge's address in the VLAN: nothing of it is left to know"
)
TestZebraServicesEntry.okfail(
    "a left filter that does not go at once: it stays until the configuration is there"
)
TestZebraServicesEntry.okfail(
    "a left filter that does not go at once: it stays until all filters are read"
)
TestZebraServicesEntry.okfail(
    "a left filter that does not go at once: then it goes, and the entry is judged"
)
TestZebraServicesEntry.okfail(
    "a left filter that does not go at once: the entry is judged once"
)
TestZebraServicesEntry.okfail(
    "a left filter that does not go at once: the bridge has the entry of its address"
)
TestZebraServicesEntry.okfail(
    "a left filter that does not go at once: nothing of it is left to know"
)
TestZebraServicesEntry.okfail(
    "a left filter in the VLAN that does not go at once: it stays until the configuration is there"
)
TestZebraServicesEntry.okfail(
    "a left filter in the VLAN that does not go at once: it stays until all filters are read"
)
TestZebraServicesEntry.okfail(
    "a left filter in the VLAN that does not go at once: then it goes, and the entry is judged"
)
TestZebraServicesEntry.okfail(
    "a left filter in the VLAN that does not go at once: the entry is judged once"
)
TestZebraServicesEntry.okfail(
    "a left filter in the VLAN that does not go at once: no entry is left"
)
TestZebraServicesEntry.okfail(
    "a left filter in the VLAN that does not go at once: nothing of it is left to know"
)
TestZebraServicesEntry.okfail("a left filter on no SVI: it stays")
TestZebraServicesEntry.okfail("a left filter on no SVI: nothing is asked of the bridge")
TestZebraServicesEntry.okfail("the put of the entry is out")
TestZebraServicesEntry.okfail("the entry is in, the filter was not judged yet")
TestZebraServicesEntry.okfail("the filter is out")
TestZebraServicesEntry.okfail("somebody deletes the entry")
TestZebraServicesEntry.okfail("it is put again")
TestZebraServicesEntry.okfail("that is refused")
TestZebraServicesEntry.okfail("the refusal is shown")
TestZebraServicesEntry.okfail("it is not tried again at once")
TestZebraServicesEntry.okfail("the pause is over")
TestZebraServicesEntry.okfail("no refusal is shown")
TestZebraServicesEntry.okfail("the filter is on its way in, the entry stays")
TestZebraServicesEntry.okfail("the filter is in, the entry goes")
TestZebraServicesEntry.okfail("no clear answer")
TestZebraServicesEntry.okfail("the entry has gone")
TestZebraServicesEntry.okfail("a new put is out")
TestZebraServicesEntry.okfail("it is late, and that is said")
TestZebraServicesEntry.okfail("it is still waited for")
TestZebraServicesEntry.okfail("the late answer counts")
TestZebraServicesEntry.okfail("nothing is waited for")
TestZebraServicesEntry.okfail("routes: none before the entry is asked for")
TestZebraServicesEntry.okfail("routes: none while the put of the entry is out")
TestZebraServicesEntry.okfail("routes: none while the filter's delete is out")
TestZebraServicesEntry.okfail("routes: none when that is refused")
TestZebraServicesEntry.okfail("routes: none while it is tried again")
TestZebraServicesEntry.okfail("routes: the filter is out")
TestZebraServicesEntry.okfail("a long queue: the put of the entry is out")
TestZebraServicesEntry.okfail("a long queue: the put waits, it is not late")
TestZebraServicesEntry.okfail("a long queue: the filter's delete is out")
TestZebraServicesEntry.okfail("a long queue: the same request waits")
TestZebraServicesEntry.okfail("a long queue: nothing is said to be refused")
TestZebraServicesEntry.okfail("a long queue: the step behind it waits")
TestZebraServicesEntry.okfail("a long queue: the answer counts")
TestZebraServicesEntry.okfail("a long queue: nothing is asked again")
TestZebraServicesEntry.okfail("an answer is late: the queue is shown")
TestZebraServicesEntry.okfail("an answer is late: nothing is shown at first")
TestZebraServicesEntry.okfail("an answer is late: the kernel had 9 s")
TestZebraServicesEntry.okfail("an answer is late: it is shown")
TestZebraServicesEntry.okfail("an answer is late: the same request is waited for")
TestZebraServicesEntry.okfail("an answer is late: it counts")
TestZebraServicesEntry.okfail("a request is lost: what the kernel has is read")
TestZebraServicesEntry.okfail("a request is lost: nothing is announced")
TestZebraServicesEntry.okfail("a request is lost: it is sent again")
TestZebraServicesEntry.okfail("a request is lost: the answer counts")
TestZebraServicesEntry.okfail("a message from before the request: the answer counts")
TestZebraServicesEntry.okfail("a message beside the request: nothing is known")
TestZebraServicesEntry.okfail("a message beside the request: it is asked again")
TestZebraServicesEntry.okfail("a device ends behind a request: it was asked for")
TestZebraServicesEntry.okfail("a device ends behind a request: it is taken back")
TestZebraServicesEntry.okfail("another filter beside a delete: nothing is known")
TestZebraServicesEntry.okfail("another filter beside a delete: it is asked again")
TestZebraServicesEntry.okfail("an address is taken off: the node was ready")
TestZebraServicesEntry.okfail("an address is taken off: it was advertised")
TestZebraServicesEntry.okfail("an address is taken off: the node still serves")
TestZebraServicesEntry.okfail("an address is taken off: it is not advertised")
TestZebraServicesEntry.okfail("an address is taken off: the kernel refuses it")
TestZebraServicesEntry.okfail("an address is taken off: it is back")
TestZebraServicesEntry.okfail("a vrrp set decides its address on its device")
TestZebraServicesEntry.okfail("a vrrp set decides no other address")
TestZebraServicesEntry.okfail("a vrrp set decides nothing on another device")
TestZebraServicesEntry.okfail("nobody decides an address without a set")
TestZebraServicesEntry.okfail("a set of another kind decides no address")
TestZebraServicesEntry.okfail("a refusal: what becomes of the frames")
TestZebraServicesEntry.okfail("no clear answer about the entry: not late after 4 s")
TestZebraServicesEntry.okfail(
    "no clear answer about the entry: late 11 s after the first request"
)
TestZebraServicesEntry.okfail(
    "no clear answer about the entry: a clear one ends the wait"
)
TestZebraServicesEntry.okfail("the entry is to go while its put is late: that was said")
TestZebraServicesEntry.okfail(
    "the entry is to go while its put is late: the delete is not out"
)
TestZebraServicesEntry.okfail(
    "the entry is to go while its put is late: the kernel had the delete for 9 s"
)
TestZebraServicesEntry.okfail(
    "the entry is to go while its put is late: the delete is late too"
)
TestZebraServicesEntry.okfail("the entry is to go while its put is late: it has gone")
TestZebraServicesEntry.okfail("an address leaves a set: the device has it")
TestZebraServicesEntry.okfail("an address leaves a set: it goes")
TestZebraServicesEntry.okfail(
    "an address leaves a set: one that somebody puts there stays"
)
TestZebraServicesEntry.okfail("a set goes: the device has it")
TestZebraServicesEntry.okfail("a set goes: it goes")
TestZebraServicesEntry.okfail("a set goes: one that somebody puts there stays")
TestZebraServicesEntry.okfail("a set leaves vrrp: the device has it")
TestZebraServicesEntry.okfail("a set leaves vrrp: it stays")
TestZebraServicesEntry.okfail("a set leaves vrrp: one that somebody puts there stays")
TestZebraServicesEntry.okfail("an IPv6 address leaves a set: the device has it")
TestZebraServicesEntry.okfail("an IPv6 address leaves a set: it goes")
TestZebraServicesEntry.okfail(
    "an IPv6 address leaves a set: one that somebody puts there stays"
)
TestZebraServicesEntry.okfail("a set with an IPv6 address goes: the device has it")
TestZebraServicesEntry.okfail("a set with an IPv6 address goes: it goes")
TestZebraServicesEntry.okfail(
    "a set with an IPv6 address goes: one that somebody puts there stays"
)
TestZebraServicesEntry.okfail(
    "a set with an IPv6 address leaves vrrp: the device has it"
)
TestZebraServicesEntry.okfail("a set with an IPv6 address leaves vrrp: it stays")
TestZebraServicesEntry.okfail(
    "a set with an IPv6 address leaves vrrp: one that somebody puts there stays"
)
TestZebraServicesEntry.okfail(
    "an address leaves a set, refused once: the device has it"
)
TestZebraServicesEntry.okfail("an address leaves a set, refused once: it goes")
TestZebraServicesEntry.okfail(
    "an address leaves a set, refused once: one that somebody puts there stays"
)
TestZebraServicesEntry.okfail("a refusal behind an answer that was not clear")
TestZebraServicesEntry.okfail("a filter that drops some frames: the node was ready")
TestZebraServicesEntry.okfail(
    "a filter that drops some frames: the node waits if it may drop"
)
TestZebraServicesEntry.okfail("a filter that drops some frames: it is taken out")
TestZebraServicesEntry.okfail("a filter that drops some frames: that is refused")
TestZebraServicesEntry.okfail("a filter that drops some frames: it is out")
TestZebraServicesEntry.okfail(
    "a filter that drops some frames to the MAC: the node was ready"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames to the MAC: the node waits if it may drop"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames to the MAC: it is taken out"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames to the MAC: that is refused"
)
TestZebraServicesEntry.okfail("a filter that drops some frames to the MAC: it is out")
TestZebraServicesEntry.okfail("a filter with another action: the node was ready")
TestZebraServicesEntry.okfail(
    "a filter with another action: the node waits if it may drop"
)
TestZebraServicesEntry.okfail("a filter with another action: it is taken out")
TestZebraServicesEntry.okfail("a filter with another action: that is refused")
TestZebraServicesEntry.okfail("a filter with another action: it is out")
TestZebraServicesEntry.okfail("a filter for another MAC: the node was ready")
TestZebraServicesEntry.okfail("a filter for another MAC: the node waits if it may drop")
TestZebraServicesEntry.okfail("a filter for another MAC: it is taken out")
TestZebraServicesEntry.okfail("a filter for another MAC: that is refused")
TestZebraServicesEntry.okfail("a filter for another MAC: it is out")
TestZebraServicesEntry.okfail(
    "a filter that drops some frames under the SVI: the node was ready"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames under the SVI: the node waits if it may drop"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames under the SVI: it is taken out"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames under the SVI: that is refused"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames under the SVI: it is out"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames to the MAC under the SVI: the node was ready"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames to the MAC under the SVI: the node waits if it may drop"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames to the MAC under the SVI: it is taken out"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames to the MAC under the SVI: that is refused"
)
TestZebraServicesEntry.okfail(
    "a filter that drops some frames to the MAC under the SVI: it is out"
)
TestZebraServicesEntry.okfail(
    "a filter with another action under the SVI: the node was ready"
)
TestZebraServicesEntry.okfail(
    "a filter with another action under the SVI: the node waits if it may drop"
)
TestZebraServicesEntry.okfail(
    "a filter with another action under the SVI: it is taken out"
)
TestZebraServicesEntry.okfail(
    "a filter with another action under the SVI: that is refused"
)
TestZebraServicesEntry.okfail("a filter with another action under the SVI: it is out")
TestZebraServicesEntry.okfail(
    "a filter for another MAC under the SVI: the node was ready"
)
TestZebraServicesEntry.okfail(
    "a filter for another MAC under the SVI: the node waits if it may drop"
)
TestZebraServicesEntry.okfail("a filter for another MAC under the SVI: it is taken out")
TestZebraServicesEntry.okfail("a filter for another MAC under the SVI: that is refused")
TestZebraServicesEntry.okfail("a filter for another MAC under the SVI: it is out")
TestZebraServicesEntry.okfail(
    "a left filter and a set that serves: it stays until the gateway is there"
)
TestZebraServicesEntry.okfail("a left filter and a set that serves: then it goes")
TestZebraServicesEntry.okfail("a left filter and a set that serves: the node is ready")
TestZebraServicesEntry.okfail(
    "a left filter under the SVI and a set that serves: it stays until the gateway is there"
)
TestZebraServicesEntry.okfail(
    "a left filter under the SVI and a set that serves: then it goes"
)
TestZebraServicesEntry.okfail(
    "a left filter under the SVI and a set that serves: the node is ready"
)
TestZebraServicesEntry.okfail(
    "a left filter and a vrrp set that serves: it stays until the gateway is there"
)
TestZebraServicesEntry.okfail("a left filter and a vrrp set that serves: then it goes")
TestZebraServicesEntry.okfail(
    "a left filter and a vrrp set that serves: the node is ready"
)
TestZebraServicesEntry.okfail(
    "a left filter under the SVI and a vrrp set that serves: it stays until the gateway is there"
)
TestZebraServicesEntry.okfail(
    "a left filter under the SVI and a vrrp set that serves: then it goes"
)
TestZebraServicesEntry.okfail(
    "a left filter under the SVI and a vrrp set that serves: the node is ready"
)
TestZebraServicesEntry.okfail("a set that serves goes: the entry is as the node")
TestZebraServicesEntry.okfail("a set that serves goes: its entry is still looked after")
TestZebraServicesEntry.okfail("a set that serves goes: no entry is left")
TestZebraServicesEntry.okfail("a set that serves goes: nothing is left to know")
TestZebraServicesEntry.okfail("a set that stands by goes: the entry is as the node")
TestZebraServicesEntry.okfail(
    "a set that stands by goes: its entry is still looked after"
)
TestZebraServicesEntry.okfail("a set that stands by goes: no entry is left")
TestZebraServicesEntry.okfail("a set that stands by goes: nothing is left to know")
TestZebraServicesEntry.okfail(
    "a set that stands by goes, the bridge's address: the entry is as the node"
)
TestZebraServicesEntry.okfail(
    "a set that stands by goes, the bridge's address: its entry is still looked after"
)
TestZebraServicesEntry.okfail(
    "a set that stands by goes, the bridge's address: the bridge has the entry of its address"
)
TestZebraServicesEntry.okfail(
    "a set that stands by goes, the bridge's address: nothing is left to know"
)
TestZebraServicesEntry.okfail(
    "a set that serves goes, the bridge's address: the entry is as the node"
)
TestZebraServicesEntry.okfail(
    "a set that serves goes, the bridge's address: its entry is still looked after"
)
TestZebraServicesEntry.okfail(
    "a set that serves goes, the bridge's address: the bridge has the entry of its address"
)
TestZebraServicesEntry.okfail(
    "a set that serves goes, the bridge's address: nothing is left to know"
)
TestZebraServicesEntry.okfail("nothing changes, no instance is told")
TestZebraServicesEntry.okfail("another VNI, the old and the new instance are told")
TestZebraServicesEntry.okfail("the MAC is the gateway's in the new one alone")
TestZebraServicesEntry.okfail(
    "the old one is asked when it does not have the MAC any more"
)
TestZebraServicesEntry.okfail(
    "the set goes, its instance is asked when it does not have the MAC any more"
)
TestZebraServicesEntry.okfail("the first delivery of a MAC answers, wherever they go")
TestZebraServicesEntry.okfail("without a delivery nobody answers")
TestZebraServicesEntry.okfail("and no element is kept for its key")
TestZebraServicesEntry.okfail(
    "an address changes hands, to external-vrrp, the address is in"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, to external-vrrp, the address is in"
)
TestZebraServicesEntry.okfail(
    "an address changes hands, to external-vrrp, an add is out"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, to external-vrrp, an add is out"
)
TestZebraServicesEntry.okfail(
    "an address changes hands, to external-vrrp, a delete is out"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, to external-vrrp, a delete is out"
)
TestZebraServicesEntry.okfail(
    "an address changes hands, to all-active, the address is in"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, to all-active, the address is in"
)
TestZebraServicesEntry.okfail("an address changes hands, to all-active, an add is out")
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, to all-active, an add is out"
)
TestZebraServicesEntry.okfail(
    "an address changes hands, to all-active, a delete is out"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, to all-active, a delete is out"
)
TestZebraServicesEntry.okfail(
    "an address changes hands, the set goes, the address is in"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, the set goes, the address is in"
)
TestZebraServicesEntry.okfail("an address changes hands, the set goes, an add is out")
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, the set goes, an add is out"
)
TestZebraServicesEntry.okfail("an address changes hands, the set goes, a delete is out")
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, the set goes, a delete is out"
)
TestZebraServicesEntry.okfail(
    "an address changes hands, the set has another MAC, the address is in"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, the set has another MAC, the address is in"
)
TestZebraServicesEntry.okfail(
    "an address changes hands, the set has another MAC, an add is out"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, the set has another MAC, an add is out"
)
TestZebraServicesEntry.okfail(
    "an address changes hands, the set has another MAC, a delete is out"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address changes hands, the set has another MAC, a delete is out"
)
TestZebraServicesEntry.okfail(
    "an address of another length leaves and comes back: it goes with the length it has"
)
TestZebraServicesEntry.okfail(
    "an address of another length leaves and comes back: it comes back with it"
)
TestZebraServicesEntry.okfail(
    "an address of another length leaves and comes back: nothing is known of a device that ended"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address of another length leaves and comes back: it goes with the length it has"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address of another length leaves and comes back: it comes back with it"
)
TestZebraServicesEntry.okfail(
    "an IPv6 address of another length leaves and comes back: nothing is known of a device that ended"
)
TestZebraServicesEntry.okfail(
    "a set with an address of another length goes and comes back: it goes with the length it has"
)
TestZebraServicesEntry.okfail(
    "a set with an address of another length goes and comes back: it comes back with it"
)
TestZebraServicesEntry.okfail(
    "a set with an address of another length goes and comes back: nothing is known of a device that ended"
)
TestZebraServicesEntry.okfail(
    "an external-vrrp set elsewhere: the device has the address"
)
TestZebraServicesEntry.okfail(
    "an external-vrrp set elsewhere: it goes with its own set"
)
TestZebraServicesEntry.okfail("an all-active set elsewhere: the device has the address")
TestZebraServicesEntry.okfail("an all-active set elsewhere: it goes with its own set")
TestZebraServicesEntry.okfail("two sets with one MAC on one SVI")
TestZebraServicesEntry.okfail("a set goes as the bridge begins to filter by VLAN")
TestZebraServicesEntry.okfail("a vrrp set goes as the bridge begins to filter by VLAN")
TestZebraServicesEntry.okfail("a set goes as the bridge ends to filter by VLAN")
TestZebraServicesEntry.okfail("a vrrp set goes as the bridge ends to filter by VLAN")
TestZebraServicesEntry.okfail("the bridge begins to filter by VLAN")
TestZebraServicesEntry.okfail("the bridge began to filter while zebra was away")
TestZebraServicesEntry.okfail("the bridge no longer filters by VLAN")
TestZebraServicesEntry.okfail("the bridge begins to filter by VLAN, vrrp sets")
TestZebraServicesEntry.okfail(
    "the bridge began to filter while zebra was away, vrrp sets"
)
TestZebraServicesEntry.okfail("the bridge no longer filters by VLAN, vrrp sets")
TestZebraServicesEntry.okfail("the bridge begins to filter by VLAN, IPv6 vrrp sets")
TestZebraServicesEntry.okfail(
    "the bridge began to filter while zebra was away, IPv6 vrrp sets"
)
TestZebraServicesEntry.okfail("the bridge no longer filters by VLAN, IPv6 vrrp sets")
TestZebraServicesEntry.okfail("a backup that routes")
TestZebraServicesEntry.okfail("a backup without the setting")
TestZebraServicesEntry.okfail("a backup on its way")
TestZebraServicesEntry.okfail("a backup behind a reverse path filter")
TestZebraServicesEntry.okfail("a reverse path filter that cannot be read")
TestZebraServicesEntry.okfail("a backup whose entry is refused")
TestZebraServicesEntry.okfail("a backup whose filter does not go")
TestZebraServicesEntry.okfail("a backup that is let")
TestZebraServicesEntry.okfail("a backup that cannot route and gets no filter")
TestZebraServicesEntry.okfail("a backup goes by the reverse path filter")
TestZebraServicesEntry.okfail("a master does not go by the reverse path filter")
TestZebraServicesEntry.okfail("a blocked backup with an address that stays")
TestZebraServicesEntry.okfail("a blocked family beside one in initialize")
TestZebraServicesEntry.okfail(
    "without the setting the family in initialize is told of alone"
)
TestZebraServicesEntry.okfail("one MAC, each family with its own address that stays")
TestZebraServicesEntry.okfail("two bridge domains with one MAC on one SVI")
TestZebraServicesEntry.okfail(
    "two bridge domains with one MAC in one VLAN of the bridge"
)
TestZebraServicesEntry.okfail("the bridge begins to filter by VLAN, backups that route")
TestZebraServicesEntry.okfail(
    "the bridge began to filter while zebra was away, backups that route"
)
TestZebraServicesEntry.okfail(
    "the bridge no longer filters by VLAN, backups that route"
)
TestZebraServicesEntry.okfail(
    "what has a place is found there, before and behind each pass"
)
