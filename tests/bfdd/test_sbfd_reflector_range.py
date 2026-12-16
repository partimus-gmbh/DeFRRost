# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestSbfdReflectorRange(frrtest.TestMultiOut):
    program = "./test_sbfd_reflector_range"


TestSbfdReflectorRange.okfail("the overlap check finds every overlap")
