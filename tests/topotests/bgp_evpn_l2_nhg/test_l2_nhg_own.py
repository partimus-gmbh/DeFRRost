#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The cases of l2_nhg_cases.py with a VXLAN device of its own for the VNI at leaf.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
# the tests run in this order
from l2_nhg_cases import (  # noqa: E402, F401
    tgen,
    leaf,
    taken,
    replaced,
    test_the_configuration_loads,
    test_frames_go_to_one_peer,
    test_a_peer_comes_and_goes,
    test_a_group_is_deleted,
    test_everything_is_deleted,
    test_a_next_hop_is_deleted,
    test_a_peer_comes_after_a_next_hop_was_deleted,
    test_a_peer_goes_after_a_next_hop_was_deleted,
    test_another_program_has_the_free_numbers,
    test_a_foreign_next_hop_has_the_number,
    test_a_refused_group_is_not_active,
    test_a_refused_group_is_tried_again,
    test_the_group_of_the_own_segment_is_deleted,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

MODE = "own"
