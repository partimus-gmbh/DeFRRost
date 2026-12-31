# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The helpers of the topotests load files of tools/bgp-convert/ by their path.
Each helper in an interpreter of its own, which has nothing else of the
converter: a file that does not find the ones it imports ends every topotest
before it begins.
"""

import os
import subprocess
import sys

import pytest

SRCDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOPOTESTS = os.path.join(SRCDIR, "tests", "topotests")


@pytest.mark.parametrize(
    "helpers",
    [
        ("bgp_model_config",),
        ("static_model",),
        ("bgp_model_config", "static_model"),
        ("static_model", "bgp_model_config"),
    ],
)
def test_a_helper_of_the_topotests_loads(helpers):
    lines = ["import sys", "path = list(sys.path)"]
    lines += ["import lib.%s" % name for name in helpers]
    lines.append("assert sys.path == path, sys.path")
    proc = subprocess.run(
        [sys.executable, "-c", "\n".join(lines)],
        cwd=TOPOTESTS,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout[-2000:]
