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
class TestZebraTcMissKernel(frrtest.TestMultiOut):
    program = "./test_zebra_tc_miss_kernel"


for case in [
    "this kernel does what its configuration says",
    "kernels that match nothing, all, refuse or ignore the key",
    "without the right to a namespace the configuration is asked",
    "the child ends at any of its calls",
    "the child waits for ever at any of its calls",
    "zebra is killed while the child waits",
    "zebra ends while the child waits",
    "a signal to both ends the child",
    "zebra stands still, and the child ends by itself",
    "no process is left",
]:
    TestZebraTcMissKernel.okfail(case)

TestZebraTcMissKernel.exit_cleanly()
