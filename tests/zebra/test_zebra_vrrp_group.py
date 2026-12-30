# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraVrrpGroup(frrtest.TestMultiOut):
    program = "./test_zebra_vrrp_group"


for line in (
    "the module loads",
    "the defaults of a group",
    "each setting of a group",
    "version 2 and its longest interval",
    "ipv4 over ipv6 on one MAC",
    "router advertisements that are switched off",
    "the order of the groups",
    "no group",
    "no configuration",
    "two elections with the lengths of the interface's subnets",
    "a length of its own and an address in no subnet",
    "ipv4 over ipv6 with two MACs advertises from the ipv6 one",
    "ipv4 over ipv6 with one MAC has one device",
    "the broadcast address of the interface's subnet waits",
    "an address of the interface itself waits",
    "a device of the operator in another VRF waits",
    "a device of the operator that is down waits",
    "of two devices with the MAC the one that is up counts",
    "an interface that is not there waits",
    "one group waits for a set, the next one runs",
    "the state of a device is a word of the schema",
    "every group in every state of its interface",
):
    TestZebraVrrpGroup.okfail(line)
