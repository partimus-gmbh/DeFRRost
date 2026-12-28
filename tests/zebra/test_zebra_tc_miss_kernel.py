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
    "kernels that match nothing, all, or ignore the key",
    "every error the filter with the key can get",
    "the child has nothing of zebra open, or there is no test",
    "without the right to a namespace the configuration is asked",
    "the child ends at any of its calls",
    "the child waits for ever at any of its calls",
    "zebra is killed while the child waits",
    "zebra ends while the child waits",
    "a signal to both ends the child",
    "the number of an ended child is held until zebra takes it",
    "no signal goes to a child that somebody else took",
    "an answer that waits for zebra counts, also behind the time limit",
    "zebra stands still, and the child ends by itself",
    "no process is left",
]:
    TestZebraTcMissKernel.okfail(case)

TestZebraTcMissKernel.exit_cleanly()
