#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
vtysh with its input from /dev/null, a file or a pipe runs the input and
exits at its end, a last line without a newline included.
"""

import os

import pytest
from lib.mgmt_edit import vtysh_input_ends
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_input_ends(tgen):
    "vtysh leaves at the end of its input."
    vtysh_input_ends(tgen.gears["r1"])


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
