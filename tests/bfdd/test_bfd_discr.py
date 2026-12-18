# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBfdDiscr(frrtest.TestMultiOut):
    program = "./test_bfd_discr"


TestBfdDiscr.okfail("a walk that yields while sessions come and go")
TestBfdDiscr.okfail("the walk ends at the highest discriminator")
