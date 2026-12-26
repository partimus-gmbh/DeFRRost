#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The rows at a leaf without a segment, where the kernel gives each VXLAN device
its one VNI ("ip link add type vxlan id 100") and the VLAN is the port's own.
Its rows name no VNI. The segments es1 and es2 are behind other leaves.
fdb_rows_common.py has the topology.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
# the tests run in this order
from fdb_rows_cases import (  # noqa: E402, F401
    behind,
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
    test_static_then_learned,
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
    test_two_vnis_exchange_their_vlans,
    test_a_hosts_port_goes_to_another_bridge,
    test_a_host_speaks_after_an_exchange,
)
from fdb_rows_common import (  # noqa: E402
    LO,
    SPARE_VLAN,
    expect,
    fdb,
    is_behind,
    run,
    speak,
)
from fdb_rows_start import (  # noqa: E402, F401
    test_wanted_rows_over_a_start,
    test_rows_of_hosts_that_left_meanwhile,
    test_the_bridges_half_of_a_leftover,
    test_a_row_of_another_program_in_a_graceful_start,
    test_a_router_mac_whose_tenant_comes_late,
)
from test_fdb_rows_foreign import (  # noqa: E402, F401
    test_a_segments_host,
    test_a_vteps_host,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

MODE = "plain"


def test_a_vni_without_its_vlan(leaves, device):
    """The device's port loses the VLAN of the VNI and keeps another, tagged. No
    row of a host is left, also none without a VLAN: it would count for the
    other one. leaf2 has no route of leaf1's host. All is back with the VLAN."""
    leaf1, leaf2, _ = leaves
    mac, own = "00:00:5e:00:53:71", "00:00:5e:00:53:72"
    speak(leaf2, mac)
    speak(leaf1, own)
    behind(leaf1, mac, 100, device, leaf2)
    expect(is_behind(leaf2, own, 100, remoteVtep=LO["leaf1"]), "leaf2 knows %s" % own)

    def left():
        found = [r for r in fdb(leaf1) if r["ifname"] == device and r["mac"] == mac]
        return str(found) if found else None

    def withdrawn():
        still = is_behind(leaf2, own, 100, remoteVtep=LO["leaf1"])()
        return "leaf2 has %s" % own if still is None else None

    run(leaf1, "bridge vlan add vid %d dev %s" % (SPARE_VLAN, device))
    try:
        run(leaf1, "bridge vlan del vid 10 dev %s" % device)
        expect(left, "the device without %s" % mac)
        expect(withdrawn, "leaf2 without the routes of leaf1")
    finally:
        run(
            leaf1,
            "bridge vlan add vid 10 pvid untagged dev %s" % device,
            "bridge vlan del vid %d dev %s" % (SPARE_VLAN, device),
        )
    behind(leaf1, mac, 100, device, leaf2)
    expect(is_behind(leaf2, own, 100, remoteVtep=LO["leaf1"]), "leaf2 knows %s" % own)
