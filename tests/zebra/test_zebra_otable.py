# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraOtable(frrtest.TestMultiOut):
    program = "./test_zebra_otable"


TestZebraOtable.okfail("ids more than 2^31 apart are found and iterated in order")
TestZebraOtable.okfail("ids around 0, 2^31 and 2^32-1 in every insertion order")
TestZebraOtable.okfail("the comparison is antisymmetric")
TestZebraOtable.okfail("the comparison is transitive")
