# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bgp_label_owner.c, in the order the program prints them.
class TestBgpLabelOwner(frrtest.TestMultiOut):
    program = "./test_bgp_label_owner"


CASES = [
    "a VRF label waiting for a chunk, the instance ends",
    "a VRF label with its callback queued, the instance ends and comes again",
    "a label of the bind cache in flight, the entry is freed",
]

for case in CASES:
    TestBgpLabelOwner.okfail("%s: " % case)
