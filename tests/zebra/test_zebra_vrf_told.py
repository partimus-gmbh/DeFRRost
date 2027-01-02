# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraVrfTold(frrtest.TestMultiOut):
    program = "./test_zebra_vrf_told"


# the cases of test_zebra_vrf_told.c, in the order it runs them
CASES = [
    "a VRF that comes up is told",
    "a VRF that was up is told once when it goes",
    "a synchronous session hears of neither",
    "a VRF held down is not told",
    "a VRF held down that a hello named is told when it goes",
    "the VRF made again on a free table is told",
    "a VRF held down that comes up is told by an add alone",
    "and by one delete when it goes",
    "a VRF held down that is renamed ends for its clients",
    "and no VRF has the old name",
    "the renamed VRF is told when it comes up",
    "the renamed VRF is told when it goes",
    "the number a hello named ends when it changes",
    "a number nobody was told ends in silence",
    "the VRF that went after two changes ends in silence",
    "each number a hello named ends: the first",
    "each number a hello named ends: the second, before the add",
    "each number a hello named ends: the last",
    "another number of a VRF that is up: the end of the old, then the add",
    "a VRF that is up and renamed: the end of the old name, then the add",
    "and no VRF has the name it had",
    "renamed into a name that is configured",
    "the VRF is the configured one",
    "renamed away from a name that is configured",
    "the configured VRF stays without a number",
    "another device of the name it had: one add",
    "both go",
    "no VRF has the default VRF's name",
    "the renamed one ends",
    "and comes with a name of its own",
    "the port is in the VRF of the configured name",
    "and the VRF is gone with its device",
    "a number leads to the VRF that has it",
    "the number of one VRF for the name of another: both end, then the add",
    "the registrations for the number were the old VRF's",
    "the VRF the number leads to ends",
    "the registrations of a VRF end with its number",
    "the VRF held down ends",
    "the registrations of a VRF held down end with its number",
    "the number of a VRF held down ends with the VRF's configuration",
    "and the registrations for it",
    "the number is told as another VRF's",
    "the old VRF's next number takes nothing from the one that has its last",
    "nor its registrations",
    "in every order of events a client knows the VRF each number leads to",
    "a VRF held down has the address of its port",
    "its name's VRF has none when the device has another name",
    "in every order of names a client has each name, its number, its port and the address",
    "in every order of names a name without a device leaves no VRF",
]

for case in CASES:
    TestZebraVrfTold.okfail(case)
