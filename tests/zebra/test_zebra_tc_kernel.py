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
class TestZebraTcKernel(frrtest.TestMultiOut):
    program = "./test_zebra_tc_kernel"


# the checks of test_zebra_tc_kernel.c, in the order it runs them
CASES = [
    "the device gets its clsact",
    "each single filter is taken and read back as right",
    "each single filter is refused a second time, and goes by its key",
    "the accept of every VLAN is taken at each place and read back as right",
    "an accept that went is gone, one with another content is told apart",
    "each accept goes by its key",
    "accepts are written together, up to a full request",
    "a refused accept is told with its VLAN and stops no other",
    "a call without its answer ends the request",
    "without a filter each frame leaves",
    "the drop of what is tagged and the drop of all stop theirs",
    "an accept lets the frames of its VLAN pass and of no other",
    "tc tells the VLAN ID that zebra wrote",
    "the drops go by their keys",
]

for case in CASES:
    TestZebraTcKernel.okfail(case)
