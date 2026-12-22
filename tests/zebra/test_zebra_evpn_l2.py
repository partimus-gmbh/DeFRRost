# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnL2(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_l2"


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

TestZebraEvpnL2.onesimple("end.")
