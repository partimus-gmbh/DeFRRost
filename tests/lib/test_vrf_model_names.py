# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVrfModelNames(frrtest.TestMultiOut):
    program = "./test_vrf_model_names"


TestVrfModelNames.okfail("name: unset linux-vrf gives the name")
TestVrfModelNames.okfail("name: linux-vrf wins over the name")
TestVrfModelNames.okfail("check: no entry is taken")
TestVrfModelNames.okfail("check: one entry is taken")
TestVrfModelNames.okfail("check: a name of 15 characters is taken")
TestVrfModelNames.okfail("check: a name of 16 characters without linux-vrf is refused")
TestVrfModelNames.okfail("check: a name of 16 characters with linux-vrf is taken")
TestVrfModelNames.okfail("check: a linux-vrf of 16 characters is refused")
TestVrfModelNames.okfail("check: a name that is another entry's linux-vrf is refused")
TestVrfModelNames.okfail("check: the pair is named in the order of the entries' names")
TestVrfModelNames.okfail("check: two entries with one linux-vrf are refused")
TestVrfModelNames.okfail("check: two entries that swap names are taken")
TestVrfModelNames.okfail("check: the default VRF beside another is taken")
TestVrfModelNames.okfail("check: every set of up to three entries as the reference")
TestVrfModelNames.okfail("validate: distinct Linux names are taken")
TestVrfModelNames.okfail(
    "validate: one Linux name of two entries is refused, both named"
)
TestVrfModelNames.okfail("validate: a Linux name longer than 15 characters is refused")
TestVrfModelNames.okfail("validate: a classic VRF of the same name is not compared")
TestVrfModelNames.okfail("validate: a tree without the list is taken")
TestVrfModelNames.okfail("validate: mgmtd's table of frr-vrf runs the rule")
