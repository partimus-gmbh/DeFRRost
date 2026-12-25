# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpZebraAssocModel(frrtest.TestMultiOut):
    program = "./test_bgp_zebra_assoc_model"


TestBgpZebraAssocModel.okfail(
    "one entry per instance, every history of at most 10 events keeps the invariants"
)
TestBgpZebraAssocModel.okfail(
    "two entries per instance, every history of at most 8 events keeps the invariants"
)
