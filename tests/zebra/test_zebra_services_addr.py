# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraServicesAddr(frrtest.TestMultiOut):
    program = "./test_zebra_services_addr"


# the checks of the program, in the order it runs them
CASES = [
    "a device is in the way on the same SVI, or where the bridge domain still ends",
    "a stray is there, not claimed, and no other's",
    "only an add waits, and not where the address is",
    "a release waits for the answer",
    "a release takes what is zebra's",
    "what is not released may stay",
]
WALKS = ["two devices", "three devices", "two addresses", "two bridge domains"]
RULES = [
    "no add while another device may have the address",
    "one device at most has it",
    "what is not zebra's stays",
    "it comes to an end",
    "the home of a node that serves gets it",
    "a standby has none",
    "no other device keeps it",
]

for case in CASES + ["%s: %s" % (w, r) for w in WALKS for r in RULES]:
    TestZebraServicesAddr.okfail(case)
