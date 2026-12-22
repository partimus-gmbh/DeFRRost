# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpZebraAssocModel(frrtest.TestMultiOut):
    program = "./test_bgp_zebra_assoc_model"


# the cases of test_bgp_zebra_assoc_model.c, in the order it runs them
CASES = [
    "the scripted histories keep the invariants",
    "a failure at each send of three changes is repaired",
    "each fault breaks the invariant named for it",
    "one entry per instance, every history of at most 9 events keeps the invariants",
    "two entries per instance, every history of at most 7 events keeps the invariants",
    "three entries of one number, every history of at most 8 events keeps the invariants",
    "every answer to two entries of one number, at most 7 events, keeps the invariants",
    "every answer to one entry per instance, at most 7 events, keeps the invariants",
]

for case in CASES:
    TestBgpZebraAssocModel.okfail(case)
