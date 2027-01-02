# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnL2(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_l2"


OFF_SHOWS = [
    "show evpn mac vni all vtep 192.0.2.1",
    "show evpn mac vni all vtep 192.0.2.1 json",
    "show evpn mac vni all",
    "show evpn mac vni all json",
    "show evpn mac vni all detail",
    "show evpn mac vni all detail json",
    "show evpn mac vni all duplicate",
    "show evpn mac vni 101",
    "show evpn mac vni 101 json",
    "show evpn mac vni 101 mac 02:00:00:00:01:01",
    "show evpn mac vni 101 vtep 192.0.2.1",
    "show evpn mac vni 101 duplicate",
    "show evpn arp-cache vni all",
    "show evpn arp-cache vni all json",
    "show evpn arp-cache vni all detail",
    "show evpn arp-cache vni all duplicate",
    "show evpn arp-cache vni 101",
    "show evpn arp-cache vni 101 ip 10.1.0.1",
    "show evpn arp-cache vni 101 vtep 192.0.2.1",
    "show evpn arp-cache vni 101 duplicate",
    "show evpn vni",
    "show evpn vni json",
    "show evpn vni detail",
    "show evpn vni 101",
    "show evpn es-evi",
    "show evpn es-evi json",
    "show evpn es-evi vni 101",
    "show evpn",
    "show evpn json",
    "show evpn domain",
    "show evpn domain json",
]


def off_shows(when):
    "Every show while EVPN is off, in the order the program asks."
    for show in OFF_SHOWS:
        TestZebraEvpnL2.okfail("off, %s: %s" % (when, show))


for bgpd in ["a new bgpd", "bgpd outlived the last zebra"]:
    for case in [
        "first mode: no instance",
        "first mode: nothing is told of one",
        "first mode: no host is told",
        "first mode: bgpd has what it had",
        "first mode: a device comes, its VNI alone starts",
        "first mode: a host behind its VNI",
        "first mode: all asked for, a VNI that starts",
        "first mode: all asked for, the one that is there",
        "first mode: all asked for, the end behind them",
        "first mode: in step",
        "first mode, %s: ran to the end" % bgpd,
    ]:
        TestZebraEvpnL2.okfail(case)

for bgpd in ["a bgpd", "no bgpd yet"]:
    TestZebraEvpnL2.okfail("mode unset, the domain gone: no domain")
    off_shows("the domain gone, the mode unset")
    for case in [
        "mode unset, the domain gone: no instance",
        "mode unset, the domain gone: nothing is sent",
        "mode unset, the domain gone: the mode comes, no instance",
        "mode unset, the domain gone: the mode comes, nothing is told",
        "mode unset, the domain gone: the mode comes, EVPN is off",
        "mode unset, the domain gone: declared again, it starts",
        "mode unset, the domain gone: declared again, one instance",
        "mode unset, the domain gone, %s: ran to the end" % bgpd,
    ]:
        TestZebraEvpnL2.okfail(case)

for change in [
    "another tenant",
    "no tenant",
    "another VNI",
    "VNIs exchanged",
    "a bridge domain renamed",
    "the domain renamed",
]:
    for device in ["a device per VNI", "a single device"]:
        TestZebraEvpnL2.okfail("before: both have what bgpd told")
        TestZebraEvpnL2.okfail("%s: told once, ends first" % change)
        TestZebraEvpnL2.okfail(
            "%s: another entry has nothing of the one before" % change
        )
        if change != "another VNI":
            TestZebraEvpnL2.okfail("%s: it takes what bgpd tells" % change)
        TestZebraEvpnL2.okfail("%s, %s: ran to the end" % (change, device))

for case in [
    "before: both have what bgpd told",
    "renamed, the underlay moved: both are new",
    "renamed, the transport disabled: none is left",
    "renamed, the transport disabled: both end",
    "renamed, the transport enabled: both are new",
    "renamed, the transport enabled: both start",
    "renamed with more: ran to the end",
]:
    TestZebraEvpnL2.okfail(case)

for device in ["a device per VNI", "a single device"]:
    for case in [
        "before: both have what bgpd told",
        "renamed, a segment: before, it is told",
        "renamed, a segment: before, the base",
        "renamed, a segment: it goes once and comes once",
        "renamed, a segment: the base again",
        "renamed, a segment: its peer still forwards",
        "renamed, a segment: both VNIs are new",
        "renamed, a segment: the same commit again sends nothing",
        "renamed, a segment, %s: ran to the end" % device,
    ]:
        TestZebraEvpnL2.okfail(case)

for case in [
    "before: both have what bgpd told",
    "unchanged: the same tree again sends nothing",
    "unchanged: nor in another order",
    "unchanged: nor do settings without a subnet",
    "unchanged: they keep what bgpd told",
    "unchanged: it is the same instance",
    "unchanged: with the new setting",
    "unchanged: one entry gone, the other stays",
    "unchanged: one entry gone, one end",
    "unchanged: ran to the end",
    "order: the bridge domains",
    "order: the subnet's end before its bridge domain's",
    "order: the bridge domain's end before its L3VNI's",
    "order: the L3VNI's end before a start",
    "order: ran to the end",
    "order, moved: the bridge domains",
    "order, moved: the subnet's end before its bridge domain's",
    "order, moved: the bridge domain's end before its L3VNI's",
    "order, moved: the L3VNI's end before a start",
    "order, moved: ran to the end",
]:
    TestZebraEvpnL2.okfail(case)

for first in ["the bridge domain's device", "the L3VNI's device"]:
    for case in [
        "full read: a bridge domain whose device is up, once",
        "full read: the L3VNI before the bridge domain",
        "full read: the bridge domain before the end of it",
        "full read: a held L3VNI is not announced",
        "full read: the bridge domain still is",
        "full read, %s first: ran to the end" % first,
    ]:
        TestZebraEvpnL2.okfail(case)

for case in [
    "devices: none, no instance",
    "devices: one comes, it starts, one nothing declares does not",
    "devices: and is held",
    "devices: a second one, it ends",
    "devices: and is gone",
    "devices: the second one goes, it is back",
    "devices: as a new one",
    "devices: the first one goes, it is back on the other",
    "devices: bound to that one",
    "devices: the last one goes, it ends",
    "devices: none is left",
    "devices: made again, it starts",
    "devices: ran to the end",
    "foreign: no instance on it",
    "foreign: nor beside one of its own",
    "foreign: nor when that one goes",
    "foreign: nothing is told",
    "foreign: it goes, the other one is used",
    "foreign: ran to the end",
    "single device: the VNI before its declaration",
    "single device: the VNI after its declaration",
    "single device: it is told",
    "single device: a VNI leaves it",
    "single device: and the instance goes",
    "single device: ran to the end",
    "underlay renamed: a device made again has its instance",
    "underlay renamed: beside the others",
    "underlay renamed: ran to the end",
    "before: both have what bgpd told",
    "blocked: its VNI goes",
    "blocked: made again, not announced",
    "blocked: forwarded, it is told",
    "blocked: ran to the end",
    "before: both have what bgpd told",
    "domain again: removed, none is left",
    "domain again: what waited is not taken",
    "domain again: what is told now is",
    "domain again: ran to the end",
]:
    TestZebraEvpnL2.okfail(case)

for again in ["another tenant", "the domain renamed"]:
    for held in ["the VLAN blocked", "the device down"]:
        for gap in ["nothing else", "all asked for", "the VNI asked for", "no bgpd"]:
            TestZebraEvpnL2.okfail("before: both have what bgpd told")
            TestZebraEvpnL2.okfail("hosts, %s: none before its VNI" % gap)
            if gap == "no bgpd":
                TestZebraEvpnL2.okfail("hosts, no bgpd: nothing is told")
            TestZebraEvpnL2.okfail("hosts, %s: behind its VNI, once" % gap)
            TestZebraEvpnL2.okfail("hosts, %s: bgpd has them" % gap)
            TestZebraEvpnL2.okfail(
                "hosts, %s, %s, %s: ran to the end" % (again, held, gap)
            )

for case in [
    "before: both have what bgpd told",
    "hosts, kinds: none before its VNI",
    "hosts, kinds: those bgpd may have",
    "hosts, kinds: ran to the end",
    "before: both have what bgpd told",
    "hosts, one instance: told while it is announced",
    "hosts, one instance: the one that is there behind its VNI, once",
    "hosts, one instance: bgpd has the one that is there",
    "hosts, one instance: it is the same",
    "hosts, one instance: ran to the end",
    "before: both have what bgpd told",
    "hosts, a new bgpd: each once behind its VNI",
    "hosts, a new bgpd: the VNI asked for once more",
    "hosts, a new bgpd: ran to the end",
    "before: both have what bgpd told",
    "hosts, one VNI asked for first: each once behind its VNI",
    "hosts, then all: each once",
    "hosts, one VNI asked for first: ran to the end",
    "before: both have what bgpd told",
    "hosts, advertise off: the VNI alone",
    "hosts, advertise on: bgpd has the host",
    "hosts, advertise off again: bgpd has none",
    "hosts, advertise on behind the pass: ran to the end",
    "before: both have what bgpd told",
    "hosts, advertise on: bgpd has the host",
    "hosts, advertise off again: bgpd has none",
    "hosts, advertise on before the pass: ran to the end",
    "before: both have what bgpd told",
    "full read: no host of a VNI over a blocked VLAN",
    "full read: a host of the other one, once",
    "full read: both have their host",
    "full read: twice asked for, twice told",
    "full read, hosts: ran to the end",
    "Linux VRF: its subnet is told",
    "Linux VRF: no bridge domain ends or starts",
    "Linux VRF: it is the same instance",
    "Linux VRF: the subnet leaves the VRF before its L3VNI comes",
    "Linux VRF: the subnet is in no VRF",
    "Linux VRF: no member of the other tenant's L3VNI when it comes",
    "Linux VRF: ran to the end",
    "subnets off: no bridge domain ends or starts",
    "subnets off: a member of its tenant's L3VNI when it comes",
    "subnets off: the subnet goes behind the L3VNI",
    "subnets off: it is gone",
    "subnets off: ran to the end",
    "before: both have what bgpd told",
    "VLAN: held by the first instance",
    "VLAN: blocked, it is given back",
    "VLAN: made again, held once",
    "VLAN: the lookup by it finds the instance",
    "VLAN: forwarding, held once",
    "VLAN: blocked, it is given back",
    "VLAN: made again, held once",
    "VLAN: the lookup by it finds the instance",
    "VLAN: forwarding, held once",
    "VLAN: behind an L3VNI, held once",
    "VLAN: behind an L3VNI, held once",
    "VLAN: ran to the end",
    "before: both have what bgpd told",
    "map: the same again ends and starts nothing",
    "map: it is the same instance",
    "map: with what bgpd told",
    "map: one VNI in the place of two",
    "map: the two end, the one starts",
    "map: ran to the end",
    "bridge late: not told without one",
    "bridge late: told with it",
    "bridge late: its VLAN held once",
    "bridge late: ran to the end",
    "freed: its instance ends",
    "freed: and is gone",
    "freed: two devices, none",
    "freed: the instance is back on the device that is left",
    "freed: bound to that one",
    "freed: ran to the end",
    "order, a shared subnet: one ends",
    "order, a shared subnet: the other one keeps it",
    "order, a shared subnet: both end",
    "order, a shared subnet: it goes once",
    "order, a shared subnet: before the L3VNI",
    "order, a shared subnet: ran to the end",
    "segments: the base",
    "segments: it stays beside another one",
    "segments: it ends, the other one is the base",
    "segments: one ends, one starts",
    "segments: two exchange their VNIs, the base is announced",
    "segments: all end, no base",
    "segments: ran to the end",
]:
    TestZebraEvpnL2.okfail(case)

for first in ["the device with one", "the device without one"]:
    for case in [
        "no address: the base has one",
        "no address: bgpd has the segment",
        "no address: the peer forwards",
        "no address: asked for all, the same base",
        "no address: asked for all, the segment again",
        "no address: the domain renamed, the same base",
        "no address: the domain renamed, once gone and once back",
        "no address: the domain renamed, the peer forwards",
        "no address: the base ends, the one left has none",
        "no address: the base ends, the segment does not stay blocked",
        "no address: it starts again and is the base",
        "no address: it starts again, bgpd has the segment",
        "no address: the base ends, the next one that has one",
        "no address: that one ends, the first is back",
        "no address: the base loses its own",
        "no address: the base loses its own, the segment does not stay blocked",
        "no address, %s first: ran to the end" % first,
    ]:
        TestZebraEvpnL2.okfail(case)

for case in [
    "underlay renamed, all asked for: both are announced, none ends",
    "underlay renamed, all asked for: with its host",
    "underlay renamed, all asked for: it is the same instance",
    "underlay renamed, all asked for: the selection stays",
    "underlay renamed, all asked for: ran to the end",
]:
    TestZebraEvpnL2.okfail(case)

for case in [
    "domain gone: every bridge domain ends",
    "domain gone: none is left",
    "domain gone: the read that ran is not complete",
    "domain gone: no EVPN VRF",
    "domain gone: the kernel's late answer says nothing",
    "domain gone: declared again, the request kept is answered",
    "domain gone: declared again, the read is complete",
    "domain gone: declared again, nothing of before",
    "domain gone: declared again, the selection has a number of its own",
    "domain gone: ran to the end",
    "read fails: the answer",
    "read fails: the VNI with the hosts zebra has",
    "read fails: the next one",
    "read fails: the next one, the same",
    "read fails: they are the same instances",
    "read fails: ran to the end",
    "before: both have what bgpd told",
    "host read fails: the domain is renamed",
    "host read fails: two MAC reads, one of neighbors",
    "host read fails: not at once",
    "host read fails: all MACs and all neighbors, once",
    "host read fails: bgpd has the host again",
    "host read fails: nobody asked",
    "host read fails: no more reads",
    "host read fails: ran to the end",
    "before: both have what bgpd told",
    "host read ends: well",
    "host read ends: well, no more",
    "host read ends: the device is gone, no more",
    "host read ends: all was read since, no more",
    "host read ends: EVPN went off, no more",
    "host read ends: ran to the end",
]:
    TestZebraEvpnL2.okfail(case)

off_shows("no domain yet")

for case in [
    "off, no domain yet: a segment made",
    "off, no domain yet: with it nothing detects duplicates",
    "off, no domain yet: without it they are detected",
    "off: a segment stays over the end of another VRF",
    "off: a segment goes with the default VRF",
    "off: no instance is found",
]:
    TestZebraEvpnL2.okfail(case)

off_shows("the domain gone")
off_shows("no underlay")

for case in [
    "off: a held L3VNI is shown",
    "off: no instance for a host",
    "off: ran to the end",
    "bgpd gone: before",
    "bgpd gone: the host stays, what it told does not",
    "bgpd gone: the next one has the host",
    "bgpd gone with graceful restart: what it told stays",
    "bgpd gone: ran to the end",
    "address: PIM has the pair",
    "address: a bridge domain is announced once with it",
    "address: PIM has the new pair and not the old one",
    "address: an L3VNI is withdrawn and announced once",
    "address: a group alone, once too",
    "address: a device comes up with another one, announced with it alone",
    "address: so is an L3VNI",
    "address: none is told as zero",
    "address: PIM has nothing left",
    "address: ran to the end",
    "move: a bridge domain has the old address on the old bridge alone",
    "move: so has an L3VNI",
    "move: a device that leaves its bridge is withdrawn, the new address is not told",
    "move: PIM has the new address all the same",
    "move: an L3VNI too",
    "move: into a VRF, nothing is told yet",
    "move: the next message withdraws, the new address is not told",
    "move: ran to the end",
    "wait: no message is through, nothing is told",
    "wait: a bridge domain and a VRF declared since are not announced",
    "wait: the L3VNI says why",
    "wait: the full read has the one from before, as it was",
    "wait: their SVIs come up, nothing is told",
    "wait: the SVI of the one from before sends it as it was",
    "wait: the next message moves the one from before",
    "wait: the bridge domain is announced with the new address and bridge",
    "wait: so is the L3VNI",
    "wait: it is up",
    "wait: PIM has the new address for both",
    "wait: ran to the end",
    "late bridge: a bridge domain stays as it was",
    "late bridge: so does an L3VNI",
    "late bridge: one declared since is not announced",
    "late bridge: it comes, the bridge domain moves to it",
    "late bridge: one that waited is announced",
    "late bridge: the L3VNI moves too",
    "late bridge: the old one is named again, told once",
    "late bridge: ran to the end",
    "same name: a bridge domain that is announced is live",
    "same name: one declared since is not announced",
    "same name: it says why",
    "same name: the bridge comes, bgpd has the bridge domain on it",
    "same name: one that waited is announced",
    "same name: it is live",
    "same name: the L3VNI is on it too",
    "same name: PIM has the new address for both",
    "same name: ran to the end",
    "filters: an L3VNI without an SVI gets another address: withdrawn",
    "filters: it says why it is down",
    "filters: another one, it is not withdrawn twice",
    "filters: the bridge is its SVI again, announced with the address of now",
    "filters: a bridge domain without a VLAN gets another address: withdrawn",
    "filters: PIM has the address of now",
    "filters: without the filter it is announced again",
    "filters: ran to the end",
    "filters: an L3VNI without an SVI gets another address: withdrawn",
    "filters: it says why it is down",
    "filters: another one, it is not withdrawn twice",
    "filters: the bridge is its SVI again, announced with the address of now",
    "filters: a bridge domain without a VLAN gets another address: withdrawn",
    "filters: PIM has the address of now",
    "filters: without the filter it is announced again",
    "filters, messages end early: ran to the end",
    "filters: another router MAC, the L3VNI is told anew",
    "filters: bgpd has the L3VNI",
    "filters: the one that is no SVI gets another MAC, bgpd has it no more",
    "filters, a router MAC: ran to the end",
    "filters: another bgpd does not have the L3VNI",
    "filters, another bgpd: ran to the end",
    "other SVI: a VLAN interface of BLUE",
    "other SVI: a VLAN interface for the L3VNI",
    "other SVI: the new address goes out with the SVI and the tenant of now",
    "other SVI: so does that of the L3VNI",
    "other SVI: the VLAN interface is ready when the bridge filters again",
    "other SVI: ran to the end",
    "segment: the base is the one with an address",
    "segment: its peer forwards",
    "segment: the last address goes, its VNI's delete is before its own",
    "segment: no base without an address",
    "segment: it does not stay blocked",
    "segment: an address comes, its instance is the base",
    "segment: blocked again",
    "segment: the base goes down, another one has no address",
    "segment: it does not stay blocked either",
    "segment: it comes up and is the base",
    "segment: blocked before the last one goes down",
    "segment: the last one went down",
    "segment: it does not stay blocked then",
    "segment: ran to the end",
    "segment: the base is the one with an address",
    "segment: its peer forwards",
    "segment: the last address goes, its VNI's delete is before its own",
    "segment: no base without an address",
    "segment: it does not stay blocked",
    "segment: an address comes, its instance is the base",
    "segment: blocked again",
    "segment: the base goes down, another one has no address",
    "segment: it does not stay blocked either",
    "segment: none is announced without a bgpd",
    "segment, no bgpd: ran to the end",
    "segment moves: blocked",
    "segment moves: no base without an address",
    "segment moves: it does not stay blocked",
    "segment moves: ran to the end",
    "segment's port: the base",
    "segment's port: another base with the same address",
    "segment's port: nothing changed for it",
    "segment's port: the first one again",
    "segment's port: another base with another address",
    "segment's port: nothing changed for it either",
    "segment's port: no base",
    "segment's port: it is open, told once",
    "segment's port: a base again",
    "segment's port: EVPN moves, the base and the peer go",
    "segment's port: ran to the end",
    "other VRF: the segment's peer before",
    "other VRF: EVPN moved, the peer ended with it",
    "other VRF: a peer told from the old one is not taken",
    "other VRF: it does not close the port",
    "other VRF: one told from the new one is",
    "other VRF: its end told from the old one leaves it",
    "other VRF: its end told from the new one",
    "other VRF: a MAC told",
    "other VRF: the MAC's end told from the old one leaves it",
    "other VRF: the MAC's end told from the new one",
    "other VRF: ran to the end",
    "session: without a bgpd PIM follows at once",
    "session: the next one is told the address of now",
    "session: a held L3VNI ends",
    "session: PIM has nothing left",
    "session: ran to the end",
    "many: each VNI is announced once",
    "many: the base has the address",
    "many: the last address goes, no base",
    "many: ran to the end",
    "underlay: without a link the tunnel is in the default VRF",
    "underlay: the domain names its VNI",
    "underlay: an L3VNI has no group, its link was not read",
    "underlay: the text says the same",
    "underlay: a link that zebra has not seen",
    "underlay: what is not known is not named",
    "underlay: the link comes, in the declared VRF",
    "underlay: it has another name",
    "underlay: it moves into another VRF",
    "underlay: it moves into the default VRF",
    "underlay: it goes",
    "underlay: bgpd hears of none of it",
    "underlay: the VRF's own device is the link",
    "underlay: a link in another namespace",
    "underlay: an address that was not read, no group",
    "underlay: the VNI keeps the address it told",
    "underlay: ran to the end",
]:
    TestZebraEvpnL2.okfail(case)

TestZebraEvpnL2.onesimple("end.")
