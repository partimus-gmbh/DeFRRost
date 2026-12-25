# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVrfZapiAddCase(frrtest.TestMultiOut):
    program = "./test_vrf_zapi_add_case"


# The lines are matched in the order the program prints them.
for line in (
    "every view of an add with a number",
    "every view of an add without a number",
    "every view of the default VRF under another name",
    "an add without a name",
    "the name of the default VRF with another number",
    "the default VRF's rule is the one of vrf_get()",
    "the line of a known number with a new name",
    "the line of a known name with a new number",
    "the line of a configured name with a held number",
    "the line of a known name and a number held by a VRF without a name",
    "the line of an add without a number",
    "the line of indexes that disagree",
    "a line longer than its buffer is cut",
):
    TestVrfZapiAddCase.okfail(line)
