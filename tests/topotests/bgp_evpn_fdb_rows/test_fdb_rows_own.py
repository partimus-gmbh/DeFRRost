#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"The kernel's rows of leaf1's MACs, with a VXLAN device for each VNI."

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
# the tests run in this order
from fdb_rows_cases import (  # noqa: E402, F401
    tgen,
    leaves,
    device,
    test_the_configuration_loads,
    test_from_a_vtep_to_another,
    test_from_a_vtep_to_a_segment_and_back,
    test_a_segments_mac_goes,
    test_from_a_vtep_to_here_and_back,
    test_from_a_segment_to_here,
    test_from_a_segment_to_here_to_a_vtep,
    test_from_here_to_a_segment,
    test_from_a_vtep_to_the_own_segment,
    test_from_a_segment_to_the_own_segment,
    test_a_host_leaves_the_segment,
    test_frames_for_a_host_that_left_the_segment,
    test_a_host_moves_while_its_row_is_let_go,
    test_static_then_learned,
    test_the_peer_of_the_own_segment_goes_away,
    test_the_own_segment_loses_its_link,
    test_an_operators_row_before_a_peers_host,
    test_a_vni_changes_its_vlan,
    test_a_full_table,
    test_room_in_a_full_table,
    test_the_show_says_why_a_row_is_missing,
    test_a_host_comes_while_the_peers_row_is_written,
    test_a_host_goes_while_its_leftover_is_removed,
    test_a_segment_between_two_vteps_at_once,
    test_a_static_leftover_of_a_local_mac,
    test_a_group_leftover_of_a_local_mac,
    test_a_mark_too_many_goes_with_the_next_change,
    test_an_operators_row_on_the_vxlan_port,
    test_a_path_of_another_program,
    test_a_vni_changes_its_device,
    test_two_vnis_exchange_their_vlans,
    test_a_hosts_port_goes_to_another_bridge,
    test_a_host_speaks_after_an_exchange,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

MODE = "own"
