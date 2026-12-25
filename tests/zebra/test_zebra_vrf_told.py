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
    "the renamed VRF is told when it comes up",
    "the renamed VRF is told when it goes",
    "the number a hello named ends when it changes",
    "a number nobody was told ends in silence",
    "the VRF that went after two changes ends in silence",
    "each number a hello named ends: the first",
    "each number a hello named ends: the second, before the add",
    "each number a hello named ends: the last",
    "another number of a VRF that is up: the end of the old, then the add",
    "a VRF whose number is another one's is not told",
    "the end of a VRF whose number is another one's is not told",
    "the end of a VRF whose number is another one's keeps that one's registrations",
    "the VRF the number leads to ends as before",
    "the registrations of a VRF end with its number",
    "the VRF held down ends",
    "the registrations of a VRF held down end with its number",
    "the number of a VRF held down ends with the VRF's configuration",
    "and the registrations for it",
    "the number is told as another VRF's",
    "the old VRF's next number takes nothing from the one that has its last",
    "nor its registrations",
    "in every order of events a client knows the VRF each number leads to",
]

for case in CASES:
    TestZebraVrfTold.okfail(case)
