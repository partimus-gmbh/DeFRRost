#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Somebody else changes or removes a row zebra wrote for a peer's host, and no
route and no port changes: zebra puts its row back. One VXLAN device for each
VNI at leaf1, see fdb_rows_common.py for the topology.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from fdb_rows_cases import (  # noqa: E402, F401
    behind,
    behind_segment,
    device,
    here,
    leaves,
    test_the_configuration_loads,
    tgen,
)
from fdb_rows_common import (  # noqa: E402
    LO,
    expect,
    remote_rows,
    rows_are,
    run,
    source,
    speak,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

MODE = "own"
BRIDGE = "bridge fdb del %s dev vxlan100 vlan 10 master"
# SOURCE is what the device's rows have to say about the VNI
DEVICE = "bridge fdb del %s dev vxlan100 self SOURCE"


def disturb(leaf1, mac, device, *commands):
    "Another program runs these commands for the rows of mac."
    there = source(leaf1, device, 100).strip()
    run(leaf1, *[command.replace("SOURCE", there) % mac for command in commands])


@pytest.mark.parametrize(
    "mac, commands",
    [
        ("00:00:5e:00:53:21", (BRIDGE,)),
        ("00:00:5e:00:53:22", (DEVICE,)),
        ("00:00:5e:00:53:23", (BRIDGE, DEVICE)),
        (
            "00:00:5e:00:53:24",
            (
                "bridge fdb replace %s dev vxlan100 dst 10.0.0.3 self SOURCE extern_learn",
            ),
        ),
        (
            "00:00:5e:00:53:25",
            ("bridge fdb replace %s dev vxlan100 vlan 10 master static sticky",),
        ),
    ],
    ids=["bridge row gone", "device row gone", "both gone", "destination", "marks"],
)
def test_a_vteps_host(leaves, device, mac, commands):
    "The host is behind leaf2."
    leaf1, leaf2, _ = leaves
    speak(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2)
    disturb(leaf1, mac, device, *commands)
    expect(
        rows_are(leaf1, mac, 100, device, remote_rows(device, LO["leaf2"])),
        "the rows of %s" % mac,
        15,
    )


def test_a_segments_host(leaves, device):
    "The host is behind the segment es2: both rows go."
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:26"
    speak(leaf2, mac, port="es2")
    behind_segment(leaf1, mac, 100, device)
    disturb(leaf1, mac, device, BRIDGE, DEVICE)
    behind_segment(leaf1, mac, 100, device)


def test_a_host_on_the_own_segment(leaves, device):
    "leaf2 has the host on the segment es1: the row of leaf1's port goes."
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:27"
    speak(leaf2, mac, port="es1")
    here(leaf1, mac, 100, device, "es1", static=True)
    run(leaf1, "bridge fdb del %s dev es1 vlan 10 master" % mac)
    here(leaf1, mac, 100, device, "es1", static=True)
