#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra of leaf1 logs each message it sends to the kernel while a MAC moves. A
module of its own: a zebra that ends here leaves nothing to look at. See
fdb_rows_common.py for the topology.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from fdb_rows_cases import (  # noqa: E402, F401
    behind_segment,
    device,
    here,
    leaves,
    test_the_configuration_loads,
    tgen,
)
from fdb_rows_common import comes, speak  # noqa: E402

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

MODE = "own"


def test_from_here_to_a_segment(leaves, device):
    "A MAC moves from leaf1's port to the segment es2."
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:18"
    leaf1.vtysh_cmd("debug zebra kernel")
    speak(leaf1, mac)
    here(leaf1, mac, 100, device)
    comes(leaf2, mac, "es2")
    behind_segment(leaf1, mac, 100, device)
