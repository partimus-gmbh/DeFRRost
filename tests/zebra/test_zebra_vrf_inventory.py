# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraVrfInventory(frrtest.TestMultiOut):
    program = "./test_zebra_vrf_inventory"


# the cases of test_zebra_vrf_inventory.c, in the order it runs them
CASES = [
    "the inventory names a held-down VRF",
    "the inventory names the unnamed placeholder of an id",
    "the inventory leaves out the enabled VRF outside the id index",
    "the inventory is every object of the id index with a known id, in id order",
    "the inventory opens with the capabilities",
    "the hello's last message is the mark",
    "the hello sends the mark once, right after the inventory",
    "the interface dump names the interfaces the other clients have",
    "the interface dump ends with its mark",
    "a held-down VRF's interface request answers none",
    "the interface request of one VRF gets no mark",
    "an enabled VRF's interface request answers its interfaces",
    "the request of a placeholder's id answers none",
    "a synchronous session gets no inventory",
    "a synchronous session gets no mark",
    "a hello with an invalid protocol gets nothing",
    "a session before its hello gets nothing of another's hello",
    "a synchronous session's interface dump is the same",
    "no interface dump names an interface of a VRF outside the id index",
    "two enabled VRFs of one id: the inventory sends the indexed one",
]

for case in CASES:
    TestZebraVrfInventory.okfail(case)
