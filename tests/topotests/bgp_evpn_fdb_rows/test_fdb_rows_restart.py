#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The rows of leaf1's VXLAN devices when a device is renamed, when zebra ends or
starts again gracefully, and when the bridge goes. With a VXLAN device for each
VNI. The tests run in this order, the last one leaves leaf1 without a bridge.
"""

import os
import signal
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from fdb_rows_cases import (  # noqa: E402, F401
    behind,
    behind_segment,
    device,
    held,
    leaves,
    segments_are_known,
    test_the_configuration_loads,
    tgen,
)
from fdb_rows_common import (  # noqa: E402
    LO,
    expect,
    fdb,
    is_behind,
    remote_rows,
    rows,
    rows_are,
    run,
    speak,
    stays,
    write_static,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

MODE = "own"


def device_has_none(leaf, macs, name):
    "A check: the device of this name is there and has no row of these MACs."

    def check():
        run(leaf, "ip link show dev %s" % name)
        left = {
            row["mac"]
            for row in fdb(leaf)
            if row["ifname"] == name
            and row["mac"] in macs
            and "self" in row.get("flags", [])
        }
        return "%s has rows of %d MACs" % (name, len(left)) if left else None

    return check


def zebra_knows(leaf, name):
    "A check: zebra has an interface of this name."

    def check():
        known = leaf.vtysh_cmd("show interface brief json", isjson=True) or {}
        return None if name in known else "zebra has %s" % sorted(known)

    return check


def test_the_device_is_renamed_while_it_goes_down(leaves):
    """The device of the VNI 200 goes down and has another name at once, while
    zebra's writes wait. The kernel keeps a static row then, zebra ends it."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:30"
    write_static(leaf2, mac, vlan=20)
    behind(leaf1, mac, 200, "vxlan200", leaf2, static=True)
    try:
        held(
            leaf1,
            (
                lambda: run(
                    leaf1,
                    "ip link set vxlan200 down && ip link set vxlan200 name vx200",
                ),
                zebra_knows(leaf1, "vx200"),
                "zebra knows the new name",
            ),
        )
        expect(device_has_none(leaf1, {mac}, "vx200"), "the row at the old VTEP", 15)
    finally:
        run(leaf1, "ip link set vx200 down", "ip link set vx200 name vxlan200")
        run(leaf1, "ip link set vxlan200 up")
    behind(leaf1, mac, 200, "vxlan200", leaf2, static=True)


def test_an_ordinary_message_after_a_graceful_start(tgen, leaves, device):
    """zebra and bgpd are killed and start again, zebra gracefully. leaf1 is cut
    off from its peers meanwhile: bgpd names the EVPN instances and has no route.
    Then the MTU of the VXLAN device changes. The rows of a segment's MAC and of
    a VTEP's stay as the zebra before wrote them."""
    leaf1, leaf2, _ = leaves
    macs = {"00:00:5e:00:53:31": "group", "00:00:5e:00:53:32": LO["leaf2"]}
    speak(leaf2, "00:00:5e:00:53:31", port="es2")
    speak(leaf2, "00:00:5e:00:53:32")
    behind_segment(leaf1, "00:00:5e:00:53:31", 100, device)
    behind(leaf1, "00:00:5e:00:53:32", 100, device, leaf2)
    options = leaf1.net.daemons_options.get("zebra", "")
    kill_router_daemons(tgen, "leaf1", ["zebra", "bgpd"], save_config=False)
    leaf1.net.daemons_options["zebra"] = (options + " -K60").strip()
    run(leaf1, "ip link set leaf1-eth0 down")
    try:
        start_router_daemons(tgen, "leaf1", ["zebra", "bgpd"])
        for mac in macs:
            expect(is_behind(leaf1, mac, 100), "zebra read the row of %s" % mac)
        run(leaf1, "ip link set %s mtu 1400" % device)
        for mac, target in macs.items():
            stays(
                rows_are(leaf1, mac, 100, device, remote_rows(device, target)),
                "the rows of %s" % mac,
                3,
            )
    finally:
        leaf1.net.daemons_options["zebra"] = options
        run(leaf1, "ip link set leaf1-eth0 up", "ip link set %s mtu 1450" % device)
    segments_are_known(leaf1)
    behind_segment(leaf1, "00:00:5e:00:53:31", 100, device)
    behind(leaf1, "00:00:5e:00:53:32", 100, device, leaf2)


@pytest.mark.parametrize("retain", [False, True], ids=["plain", "retain"])
def test_the_stop_leaves_no_row(tgen, leaves, device, retain):
    """zebra ends itself with 1,000 MACs of leaf2 and a static one. Their rows
    go, also with --retain: those of EVPN are not retained."""
    leaf1, leaf2, _ = leaves
    macs = {"00:00:5e:01:%02x:%02x" % (n // 256, n % 256) for n in range(1000)}
    static = "00:00:5e:00:53:33"
    options = leaf1.net.daemons_options.get("zebra", "")
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    leaf1.net.daemons_options["zebra"] = (
        options + (" --retain" if retain else "")
    ).strip()
    try:
        start_router_daemons(tgen, "leaf1", ["zebra"])
        for part in range(0, 1000, 200):
            speak(leaf2, *sorted(macs)[part : part + 200])
        write_static(leaf2, static)
        behind(leaf1, static, 100, device, leaf2, static=True)

        def written():
            table = fdb(leaf1)
            have = {
                row["mac"]
                for row in table
                if row["ifname"] == device and row.get("dst") == LO["leaf2"]
            }
            return None if macs <= have else "%d rows" % len(macs & have)

        expect(written, "the rows of 1,000 MACs", 60)
        zebra = leaf1.claim_locked_pidfile("/var/run/frr/zebra.pid")
        assert zebra.signal(signal.SIGTERM), "zebra is not there"

        def ended():
            return "zebra runs" if zebra.running() else None

        expect(ended, "zebra ends", 60)
        left = device_has_none(leaf1, macs | {static}, device)()
        assert left is None, left
        bridge = rows(leaf1, static, 100, device)["bridge"]
        assert bridge == [], "the bridge has %s" % bridge
    finally:
        leaf1.net.daemons_options["zebra"] = options
        kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
        start_router_daemons(tgen, "leaf1", ["zebra"])
    segments_are_known(leaf1)
    behind(leaf1, static, 100, device, leaf2, static=True)


def test_a_bridge_is_deleted_alone(leaves, device):
    """leaf1's bridge goes, its VXLAN devices stay. No row of a MAC is left on
    one, a static one neither."""
    leaf1, leaf2, _ = leaves
    macs = {"00:00:5e:00:53:34", "00:00:5e:00:53:35"}
    speak(leaf2, "00:00:5e:00:53:34")
    write_static(leaf2, "00:00:5e:00:53:35")
    behind(leaf1, "00:00:5e:00:53:34", 100, device, leaf2)
    behind(leaf1, "00:00:5e:00:53:35", 100, device, leaf2, static=True)
    run(leaf1, "ip link del br0")
    topotest.expect_within(
        device_has_none(leaf1, macs, device), None, 10, "the device's rows go"
    )
    stays(device_has_none(leaf1, macs, device), "the device without rows", 3)
