# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import subprocess

import frrtest
import pytest


@pytest.mark.skipif(
    subprocess.run(["unshare", "-n", "true"], stderr=subprocess.DEVNULL).returncode
    != 0,
    reason="no right to make a network namespace",
)
class TestEvpnTeachKernel(frrtest.TestMultiOut):
    program = "./test_evpn_teach_kernel"


# the checks of test_evpn_teach_kernel.c, in the order it runs them
CASES = [
    "all filters go, also where there is none",
    "from no pair, the next try",
    "from no pair, a new zebra tries again",
    "from the pair of the zebra before, the next try",
    "from the pair of the zebra before, a new zebra tries again",
    "from a damaged pair, the next try",
    "from a damaged pair, a new zebra tries again",
    "a port that is gone is no fault of the pair",
    "a pair that is gone is made anew for the port",
    "nothing is left at the end",
]

for case in CASES:
    TestEvpnTeachKernel.okfail(case)
