# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnLook(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_look"


# the cases of test_zebra_evpn_look.c, in the order it runs them
CASES = [
    "again: the VXLAN device's message tells nothing",
    "again: nor the SVI's",
    "again: nor the bridge's",
    "again: the rows stay",
    "again: the case ran to its end",
    "MAC of the SVI: told once, no end",
    "MAC of the SVI: the next hop is written again",
    "MAC of the SVI: the case ran to its end",
    "MAC of the bridge: told once, no end",
    "MAC of the bridge: the next hop is written again",
    "MAC of the bridge: the case ran to its end",
    "MAC of a single device: a next hop on it and on the SVI before",
    "MAC of a single device: bgpd is told nothing",
    "MAC of a single device: its next hop is written again",
    "MAC of a single device: the case ran to its end",
    "request: the L3VNI goes out in front of the end of the answer",
    "request: the case ran to its end",
    "filtering off: told once with the bridge as SVI, no end",
    "filtering off: the rows are on the bridge",
    "filtering on: told once with the VLAN device, no end",
    "filtering on: the rows are at the VLAN again",
    "filtering switched: the case ran to its end",
    "filtering off below a single device: the end is told",
    "filtering off below a single device: no VLAN names the VNI",
    "filtering off below a single device: the case ran to its end",
    "device deleted: the end is told",
    "device deleted: no row is left",
    "device made again: told again",
    "device made again: what the route holds is at it",
    "device deleted: the case ran to its end",
    "route before the device: told once it serves",
    "route before the device: its rows come with it",
    "route before the device: the case ran to its end",
    "other VLAN: told once, no end",
    "other VLAN: the rows follow",
    "other VLAN: the case ran to its end",
    "other VLAN without bgpd: the rows follow",
    "other VLAN without bgpd: the case ran to its end",
    "SVI renamed: bgpd is told nothing",
    "SVI renamed: the next hop is on it",
    "SVI renamed: the case ran to its end",
    "device renamed: the end and the start are told",
    "device renamed: it serves on the device of the new name",
    "device renamed: the rows are there",
    "device renamed: the case ran to its end",
    "link in another namespace: the end is told",
    "link in another namespace: that is the reason",
    "link in another namespace: the case ran to its end",
    "PTM without link detection: bgpd is told no end",
    "PTM without link detection: and it is shown as up",
    "PTM without link detection: the case ran to its end",
    "SVI of another tenant: down with that reason",
    "SVI of another tenant: the operator is warned of it",
    "SVI of its tenant again: up, and the next misplaced one is warned of",
    "SVI of another tenant: the case ran to its end",
    "second SVI: bgpd is told nothing when it comes",
    "second SVI: nor when it goes down",
    "second SVI: the instance is up all the time",
    "second SVI: it takes over from the first one, no end",
    "second SVI: the next hop is on it",
    "second SVI: the case ran to its end",
    "two VNIs of a VLAN: both have the SVI",
    "two VNIs of a VLAN: the case ran to its end",
    "two VNIs of a VLAN, the other one first: both have the SVI",
    "two VNIs of a VLAN, the other one first: the case ran to its end",
    "exchange: each VLAN has the SVI of the other tenant, both ends are told",
    "exchange: with the SVIs exchanged too both serve",
    "exchange: RED's rows are at its new VLAN",
    "exchange: the case ran to its end",
]

for case in CASES:
    TestZebraEvpnLook.okfail(case)

TestZebraEvpnLook.onesimple("end.")
