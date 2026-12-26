# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpOwnMacs(frrtest.TestMultiOut):
    program = "./test_bgp_own_macs"


for case in [
    "a MAC that an interface has is an own one at any time",
    "behind a gathering a MAC is an own one exactly if somebody has it",
    "the imports have looked at each MAC since its answer changed",
    "the imports are told only of another answer",
    "nothing is gathered while the daemon ends",
]:
    TestBgpOwnMacs.okfail(case)
