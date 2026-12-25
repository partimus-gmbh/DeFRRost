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

import json
import os
import signal
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.held_zebra import SlowDataplane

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
    forget,
    is_gone,
    remote_rows,
    rows,
    rows_are,
    run,
    speak,
    stays,
    write_static,
    zebra_mac,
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


def instance_is_on(leaf, vni, name):
    "A check: zebra has the EVPN instance of the VNI on this device."

    def check():
        got = leaf.vtysh_cmd("show evpn vni %d json" % vni, isjson=True) or {}
        found = got.get("vxlanInterface")
        return None if found == name else "zebra has %s" % json.dumps(got)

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


def test_the_device_is_renamed_while_a_removal_waits(leaves):
    """The kernel's socket takes no write of zebra when a static MAC of the VNI
    200 goes, so its removal waits for another try. The device goes down and has
    another name then. The row goes when the socket works again."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:36"
    write_static(leaf2, mac, vlan=20)
    behind(leaf1, mac, 200, "vxlan200", leaf2, static=True)
    broken = SlowDataplane(leaf1, 0, error="ENOBUFS")
    try:
        forget(leaf2, mac, vlan=20)
        expect(is_gone(leaf1, mac, 200), "%s is gone" % mac)
        run(leaf1, "ip link set vxlan200 down && ip link set vxlan200 name vx200")
        expect(zebra_knows(leaf1, "vx200"), "zebra knows the new name")
        assert device_has_none(leaf1, {mac}, "vx200")(), "the row went without zebra"
    finally:
        broken.stop()
    try:
        # zebra asks again every 10 s
        topotest.expect_within(
            device_has_none(leaf1, {mac}, "vx200"), None, 12, "the row goes"
        )
    finally:
        run(leaf1, "ip link set vx200 down", "ip link set vx200 name vxlan200")
        run(leaf1, "ip link set vxlan200 up")
    write_static(leaf2, mac, vlan=20)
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
        expect(instance_is_on(leaf1, 100, device), "zebra has the instance")
        run(leaf1, "ip link set %s mtu 1400" % device)
        for mac, target in macs.items():
            stays(
                rows_are(leaf1, mac, 100, device, remote_rows(device, target)),
                "the rows of %s" % mac,
                3,
            )
            entry = zebra_mac(leaf1, mac, 100)
            assert not entry, "zebra has a MAC by its row: %s" % json.dumps(entry)
    finally:
        leaf1.net.daemons_options["zebra"] = options
        run(leaf1, "ip link set leaf1-eth0 up", "ip link set %s mtu 1450" % device)
    segments_are_known(leaf1)
    behind_segment(leaf1, "00:00:5e:00:53:31", 100, device)
    behind(leaf1, "00:00:5e:00:53:32", 100, device, leaf2)


def test_a_restart_with_an_ambiguous_vni(tgen, leaves, device):
    """zebra is killed and starts gracefully with a second device of the VNI 100.
    No EVPN instance has the VNI then, and the row from before goes at the end of
    the start."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:37"
    write_static(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2, static=True)
    options = leaf1.net.daemons_options.get("zebra", "")
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    leaf1.net.daemons_options["zebra"] = (options + " -K20").strip()
    run(
        leaf1,
        "ip link add second type vxlan id 100 dstport 4791 local %s nolearning"
        % LO["leaf1"],
        "ip link set second master br0 addrgenmode none",
        "bridge vlan add vid 40 pvid untagged dev second",
        "ip link set second up",
    )
    try:
        start_router_daemons(tgen, "leaf1", ["zebra"])
        topotest.expect_within(
            device_has_none(leaf1, {mac}, device), None, 40, "the row goes"
        )
        stays(device_has_none(leaf1, {mac}, device), "the device without it", 3)
    finally:
        leaf1.net.daemons_options["zebra"] = options
        run(leaf1, "ip link del second")
    segments_are_known(leaf1)
    behind(leaf1, mac, 100, device, leaf2, static=True)


def test_bgpd_goes_while_a_local_neighbor_has_the_mac(tgen, leaves, device):
    """leaf1 has a neighbor of its own with the MAC of a host behind leaf2. bgpd
    is killed. The MAC stays with zebra for the neighbor, its row goes."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:38"
    run(
        leaf1,
        "bridge vlan add vid 10 dev br0 self",
        "ip link add link br0 name br0.10 type vlan id 10",
        "ip link set br0.10 addrgenmode none up",
    )
    write_static(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2, static=True)
    try:
        run(
            leaf1, "ip neigh replace 10.1.0.38 lladdr %s dev br0.10 nud permanent" % mac
        )

        def has_neighbor():
            entry = zebra_mac(leaf1, mac, 100)
            text = json.dumps(entry.get("neighbors"))
            return None if "10.1.0.38" in text else "zebra has %s" % json.dumps(entry)

        expect(has_neighbor, "zebra knows the neighbor")
        kill_router_daemons(tgen, "leaf1", ["bgpd"], save_config=False)
        topotest.expect_within(
            device_has_none(leaf1, {mac}, device), None, 10, "the row goes"
        )
        assert has_neighbor() is None, "zebra keeps the MAC for the neighbor"
    finally:
        start_router_daemons(tgen, "leaf1", ["bgpd"])
        run(leaf1, "ip link del br0.10", "bridge vlan del vid 10 dev br0 self")
    segments_are_known(leaf1)
    behind(leaf1, mac, 100, device, leaf2, static=True)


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

        def known():
            out = leaf1.vtysh_cmd("show evpn mac vni 100 json", isjson=True) or {}
            told = out.get("macs", {}).items()
            have = {mac for mac, entry in told if entry.get("type") == "remote"}
            return None if macs <= have else "%d MACs" % len(macs & have)

        # the rows can be those of the zebra that was killed, zebra ends its own
        expect(known, "zebra has 1,000 MACs", 60)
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
