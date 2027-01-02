# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisPduCounter(frrtest.TestMultiOut):
    program = "./test_isis_pdu_counter"


TestIsisPduCounter.okfail("a known type is counted, not logged unless asked for")
TestIsisPduCounter.okfail("a known type is counted and logged by its name")
TestIsisPduCounter.okfail(
    "every type a PDU can carry is logged, the ten known ones counted"
)
