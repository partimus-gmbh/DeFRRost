#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The changes of a MAC's place after which the kernel's rows are looked at, for
both forms of leaf1's VXLAN device. See fdb_rows_common.py for the topology.
Each test has MACs of its own, and first waits until zebra says what the change
means. Then the rows have to follow.
"""

import errno
import json
import os
import sys

import pytest
from lib import topotest
from lib.held_zebra import SlowDataplane
from lib.mgmt_edit import config_loads_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from fdb_rows_common import (  # noqa: E402
    ESI,
    FEW,
    LEAVES,
    LO,
    NO_ROWS,
    SPARE_VLAN,
    VLAN,
    arrive,
    by_vni,
    carrier,
    comes,
    expect,
    fdb,
    forget,
    is_behind,
    is_gone,
    is_here,
    local_rows,
    map_vni,
    remote_rows,
    rows,
    rows_are,
    run,
    source,
    speak,
    start,
    stays,
    unmap_vni,
    vxlan_device,
    write_static,
    zebra_mac,
    zebra_says,
)


# how long a message of zebra to the kernel waits, where a test holds it
HOLD = 3


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(request.module, request.module.MODE)
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def leaves(tgen):
    "The three leaves."
    return [tgen.gears[name] for name in LEAVES]


@pytest.fixture
def device(request):
    "leaf1's VXLAN device of the VNI 100."
    return "vxlan0" if request.module.MODE == "svd" else "vxlan100"


def device_of(device, vni):
    "leaf1's VXLAN device of the VNI, by the one of the VNI 100."
    return device if device == "vxlan0" else "vxlan%d" % vni


def behind(leaf1, mac, vni, device, leaf, static=False):
    "zebra has mac behind leaf, and so has the kernel."
    vtep = LO[leaf.name]
    expect(
        is_behind(leaf1, mac, vni, remoteVtep=vtep, stickyMac=static or None),
        "%s of the VNI %d behind %s" % (mac, vni, leaf.name),
    )
    expect(
        rows_are(leaf1, mac, vni, device, remote_rows(device, vtep, static)),
        "the rows of %s behind %s" % (mac, leaf.name),
        15,
    )


def behind_segment(leaf1, mac, vni, device):
    "zebra has mac behind the segment es2, and the kernel by its group."
    expect(
        is_behind(leaf1, mac, vni, remoteEs=ESI["es2"]),
        "%s behind the segment" % mac,
    )
    expect(
        rows_are(leaf1, mac, vni, device, remote_rows(device, "group")),
        "the rows of %s behind the segment" % mac,
        15,
    )


def here(leaf1, mac, vni, device, port="p1", static=False):
    "zebra has mac on the port, and so has the kernel, with no row elsewhere."
    expect(is_here(leaf1, mac, vni, intf=port), "%s on %s" % (mac, port))
    expect(
        rows_are(leaf1, mac, vni, device, local_rows(port, static)),
        "the rows of %s on %s" % (mac, port),
        15,
    )


def nowhere(leaf1, mac, vni, device):
    "zebra has no host with mac, and the kernel has no row."
    expect(is_gone(leaf1, mac, vni), "%s is gone" % mac)
    expect(rows_are(leaf1, mac, vni, device, NO_ROWS), "no rows of %s" % mac, 15)


def segment(leaf, name):
    "zebra's segment."
    return leaf.vtysh_cmd("show evpn es %s json" % ESI[name], isjson=True)


def segments_are_known(leaf1):
    "leaf1 has the nexthop groups of both segments."

    def check():
        for name in ("es1", "es2"):
            entry = segment(leaf1, name)
            if "nexthopGroupActive" not in entry.get("flags", []):
                return "%s: %s" % (name, json.dumps(entry))
        return None

    expect(check, "the groups of the segments", 60)


def test_the_configuration_loads(tgen, leaves):
    "The leaves take their frr.conf, and leaf1 has the groups of the segments."
    for leaf in leaves:
        config_loads_ok(leaf)
    segments_are_known(leaves[0])


def test_from_a_vtep_to_another(leaves, device):
    "A MAC moves from leaf2 to leaf3, and goes."
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:01"
    speak(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2)
    comes(leaf3, mac)
    behind(leaf1, mac, 100, device, leaf3)
    # else leaf2 has the host too, and it goes back there
    expect(is_behind(leaf2, mac, 100), "leaf2 has lost %s" % mac)
    forget(leaf3, mac)
    nowhere(leaf1, mac, 100, device)


def test_from_a_vtep_to_a_segment_and_back(leaves, device):
    "A MAC moves from leaf3's own port to the segment es2, and back."
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:02"
    speak(leaf3, mac)
    behind(leaf1, mac, 100, device, leaf3)
    comes(leaf2, mac, "es2")
    behind_segment(leaf1, mac, 100, device)
    comes(leaf3, mac)
    behind(leaf1, mac, 100, device, leaf3)


def test_a_segments_mac_goes(leaves, device):
    "A MAC behind the segment es2 is withdrawn."
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:03"
    speak(leaf2, mac, port="es2")
    behind_segment(leaf1, mac, 100, device)
    forget(leaf2, mac, "es2")
    nowhere(leaf1, mac, 100, device)


def test_from_a_vtep_to_here_and_back(leaves, device):
    "A MAC moves from leaf2 to leaf1's port and back."
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:04"
    speak(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2)
    speak(leaf1, mac)
    here(leaf1, mac, 100, device)
    comes(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2)


def test_from_a_segment_to_here(leaves, device):
    "A MAC moves from the segment es2 to leaf1's port."
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:05"
    speak(leaf2, mac, port="es2")
    behind_segment(leaf1, mac, 100, device)
    speak(leaf1, mac)
    here(leaf1, mac, 100, device)


def test_from_a_segment_to_here_to_a_vtep(leaves, device):
    """A MAC moves from the segment es2 to leaf1's port, and from there to
    leaf3's own port."""
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:06"
    speak(leaf2, mac, port="es2")
    behind_segment(leaf1, mac, 100, device)
    speak(leaf1, mac)
    expect(is_here(leaf1, mac, 100, intf="p1"), "%s on p1" % mac)
    comes(leaf3, mac)
    behind(leaf1, mac, 100, device, leaf3)


def test_from_here_to_a_segment(leaves, device):
    "A MAC moves from leaf1's port to the segment es2."
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:17"
    speak(leaf1, mac)
    here(leaf1, mac, 100, device)
    comes(leaf2, mac, "es2")
    behind_segment(leaf1, mac, 100, device)


def test_from_a_vtep_to_the_own_segment(leaves, device):
    """A MAC moves from leaf3 to the segment es1, which leaf1 has too: leaf2
    hears it there."""
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:07"
    speak(leaf3, mac)
    behind(leaf1, mac, 100, device, leaf3)
    comes(leaf2, mac, "es1")
    here(leaf1, mac, 100, device, "es1", static=True)
    comes(leaf3, mac, until=is_behind(leaf1, mac, 100, remoteVtep=LO["leaf3"]))
    behind(leaf1, mac, 100, device, leaf3)


def test_from_a_segment_to_the_own_segment(leaves, device):
    "A MAC moves from the segment es2 to the segment es1, and to leaf3's port."
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:08"
    speak(leaf2, mac, port="es2")
    behind_segment(leaf1, mac, 100, device)
    comes(leaf2, mac, "es1")
    here(leaf1, mac, 100, device, "es1", static=True)
    comes(leaf3, mac, until=is_behind(leaf1, mac, 100, remoteVtep=LO["leaf3"]))
    behind(leaf1, mac, 100, device, leaf3)


def leaf1_alone_hears(leaves, mac, device):
    """A host on the segment es1 that speaks to leaf1 alone. leaf2 has it from
    leaf1, and leaf1 has that from leaf2."""
    leaf1, leaf2, leaf3 = leaves
    speak(leaf1, mac, port="es1")
    expect(
        is_here(
            leaf1,
            mac,
            100,
            intf="es1",
            peerProxy=True,
            peerActive=None,
            localInactive=None,
        ),
        "leaf1 alone hears %s" % mac,
    )
    here(leaf1, mac, 100, device, "es1", static=True)
    here(leaf2, mac, 100, "vxlan100", "es1", static=True)
    expect(is_behind(leaf3, mac, 100, remoteEs=ESI["es1"]), "leaf3 has %s" % mac)


def test_a_host_leaves_the_segment(leaves, device):
    """A host on the segment es1 that leaf1 alone hears moves to leaf3's port.
    It is there after its first word and after each later one: neither leaf of
    the segment claims it back."""
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:2a"
    leaf1_alone_hears(leaves, mac, device)

    def moved():
        return (
            is_here(leaf3, mac, 100, intf="p1")()
            or is_behind(leaf1, mac, 100, remoteVtep=LO["leaf3"])()
            or is_behind(leaf2, mac, 100, remoteVtep=LO["leaf3"])()
        )

    sequences = []
    for word in ("first", "second", "third"):
        speak(leaf3, mac)
        topotest.expect_within(moved, None, 10, "%s at leaf3, %s word" % (mac, word))
        stays(moved, "%s at leaf3 after its %s word" % (mac, word), 3)
        sequences.append(zebra_mac(leaf3, mac, 100).get("localSequence"))
    assert sequences == sequences[:1] * 3, "one move, not one for each word"
    behind(leaf1, mac, 100, device, leaf3)
    behind(leaf2, mac, 100, "vxlan100", leaf3)


def test_frames_for_a_host_that_left_the_segment(leaves, device):
    """The same move. The hosts behind the leaves of the segment reach the host
    at leaf3, after one word of it, as they reach one that was always there."""
    leaf1, leaf2, leaf3 = leaves
    mac, settled = "00:00:5e:00:53:2b", "00:00:5e:00:53:2e"

    def came(to):
        return {
            leaf.name: arrive(leaf, leaf3, to, sender)
            for leaf, sender in (
                (leaf1, "00:00:5e:00:53:2c"),
                (leaf2, "00:00:5e:00:53:2d"),
            )
        }

    speak(leaf3, settled)
    for leaf in (leaf1, leaf2):
        expect(
            is_behind(leaf, settled, 100, remoteVtep=LO["leaf3"]),
            "%s has %s behind leaf3" % (leaf.name, settled),
        )
    behind(leaf1, settled, 100, device, leaf3)
    got = came(settled)
    assert got == {"leaf1": 5, "leaf2": 5}, "the host that stayed, of 5: %s" % got

    leaf1_alone_hears(leaves, mac, device)
    speak(leaf3, mac)
    topotest.sleep(5, "the leaves hear of the move, and of what follows it")
    got = came(mac)
    assert got == {"leaf1": 5, "leaf2": 5}, "the host that moved, of 5: %s" % got


def test_a_host_moves_while_its_row_is_let_go(leaves, device):
    """leaf1 and leaf2 have a host on the segment es1. leaf2 loses its link to
    the others, and while leaf1 writes the row anew for a host of its own, the
    host comes to leaf3's port. What the kernel tells of that write is no word
    of the host: it stays at leaf3, and one move is all there is."""
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:2f"
    speak(leaf2, mac, port="es1")
    here(leaf1, mac, 100, device, "es1", static=True)
    speak(leaf1, mac, port="es1")
    expect(is_here(leaf1, mac, 100, localInactive=None), "%s speaks to leaf1" % mac)
    moved = is_behind(leaf1, mac, 100, remoteVtep=LO["leaf3"])

    def leaf2_is_gone():
        vni = json.dumps(leaf1.vtysh_cmd("show evpn vni 100 json", isjson=True))
        return "leaf1 has leaf2 yet" if LO["leaf2"] in vni else None

    holdtime = "configure terminal\nevpn mh mac-holdtime %d"
    try:
        # what else follows the lost link is written before the host is let go
        leaf1.vtysh_cmd(holdtime % 10)
        run(leaf2, "ip link set leaf2-eth0 down")
        expect(leaf2_is_gone, "leaf1 without leaf2")
        held(
            leaf1,
            (
                lambda: None,
                is_here(leaf1, mac, 100, intf="es1", peerActive=None, peerProxy=None),
                "%s without a peer" % mac,
            ),
            (lambda: comes(leaf3, mac), moved, "%s behind leaf3" % mac),
        )
        sequence = zebra_mac(leaf3, mac, 100).get("localSequence")
        stays(moved, "%s at leaf3" % mac, 5)
        behind(leaf1, mac, 100, device, leaf3)
        assert zebra_mac(leaf3, mac, 100).get("localSequence") == sequence, "one move"
    finally:
        leaf1.vtysh_cmd(holdtime % 2)
        run(leaf2, "ip link set leaf2-eth0 up")
        segments_are_known(leaf1)


def test_static_then_learned(leaves, device):
    "A MAC leaf2 calls static, and then no more."
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:09"
    write_static(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2, static=True)
    forget(leaf2, mac)
    speak(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2)


def test_the_peer_of_the_own_segment_goes_away(leaves, device):
    """leaf1 and leaf2 have a host on the segment es1. leaf2 loses its link to
    the others: the host is leaf1's alone, and the bridge can age its row."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:0b"
    speak(leaf2, mac, port="es1")
    here(leaf1, mac, 100, device, "es1", static=True)
    speak(leaf1, mac, port="es1")
    expect(is_here(leaf1, mac, 100, localInactive=None), "%s speaks to leaf1" % mac)
    run(leaf2, "ip link set leaf2-eth0 down")
    try:
        expect(
            is_here(leaf1, mac, 100, intf="es1", peerActive=None, peerProxy=None),
            "%s without a peer" % mac,
        )
        here(leaf1, mac, 100, device, "es1")
    finally:
        run(leaf2, "ip link set leaf2-eth0 up")
        segments_are_known(leaf1)


def test_the_own_segment_loses_its_link(leaves, device):
    """The segment es1 is down at leaf1 and comes back. leaf2 has the host all
    the time, so leaf1 has it by the segment's group meanwhile."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:0c"
    speak(leaf2, mac, port="es1")
    here(leaf1, mac, 100, device, "es1", static=True)
    try:
        carrier(leaf1, "es1", False)
        expect(
            lambda: (
                "es1 is up"
                if "operUp" in segment(leaf1, "es1").get("flags", [])
                else None
            ),
            "es1 is down",
        )
        wanted = remote_rows(device, "group")
        expect(rows_are(leaf1, mac, 100, device, wanted), "%s with es1 down" % mac)
    finally:
        carrier(leaf1, "es1", True)
    here(leaf1, mac, 100, device, "es1", static=True)


def test_an_operators_row_before_a_peers_host(leaves, device):
    """The operator wrote a static row, one that is not sticky, on leaf1's port.
    Then the host comes to leaf2."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:0d"
    run(leaf1, "bridge fdb add %s dev p1 vlan 10 master static" % mac)
    expect(is_here(leaf1, mac, 100, intf="p1"), "%s on p1" % mac)
    comes(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2)


def places(leaf, macs, vni, device, vlan):
    "How many of macs have a bridge row at the device in the VLAN, and a device row."
    table = fdb(leaf)
    bridge = {
        r["mac"]
        for r in table
        if r.get("master") == "br0"
        and "self" not in r.get("flags", [])
        and r["ifname"] == device
        and r.get("vlan") == vlan
    }
    tunnel = {
        r["mac"]
        for r in table
        if r["ifname"] == device and "dst" in r and r.get("src_vni", vni) == vni
    }
    return len(bridge & macs), len(tunnel & macs)


def change_vlan(leaf1, device, old, vlan):
    "The VNI 100 goes from the VLAN old to vlan."
    if by_vni(leaf1, device):
        # the kernel maps a VNI to one VLAN
        unmap_vni(leaf1, 100, old, device)
        map_vni(leaf1, 100, vlan, device)
        return
    map_vni(leaf1, 100, vlan, device)
    unmap_vni(leaf1, 100, old, device)


def test_a_vni_changes_its_vlan(leaves, device):
    """The VNI 100 with 200 MACs goes to another VLAN and back. The rows follow
    and none is left in the old one."""
    leaf1, leaf2, _ = leaves
    macs = {"00:00:5e:00:54:%02x" % n for n in range(200)}
    speak(leaf2, *sorted(macs))

    def moved(vlan, old):
        def check():
            new = places(leaf1, macs, 100, device, vlan)
            left = places(leaf1, macs, 100, device, old)[0]
            if (new, left) == ((200, 200), 0):
                return None
            return "in the VLAN %d and on the device %s, left in %d: %d" % (
                vlan,
                new,
                old,
                left,
            )

        return check

    expect(moved(10, SPARE_VLAN), "the rows before", 60)
    for vlan, old in ((SPARE_VLAN, 10), (10, SPARE_VLAN)):
        change_vlan(leaf1, device, old, vlan)
        for look in (expect, stays):
            look(moved(vlan, old), "the VNI 100 in the VLAN %d" % vlan)


def fill(leaf1, leaf2, macs):
    """leaf2 has these MACs in the VNI 300, more than leaf1's device takes. The
    ones the device took and the ones it refused."""
    speak(leaf2, *macs, vlan=30)
    for mac in macs:
        expect(is_behind(leaf1, mac, 300), "%s behind leaf2" % mac)

    def check():
        table = fdb(leaf1)
        got = [
            mac
            for mac in macs
            if rows(leaf1, mac, 300, "vxlan300", table=table)["device"]
        ]
        taken[:] = got
        return None if len(got) == FEW - 1 else "the device has %s" % got

    taken = []
    expect(check, "the device is full")
    return taken, [mac for mac in macs if mac not in taken]


def empty(leaf1, leaf2, macs):
    "leaf2 has lost these MACs, and leaf1 too."
    for mac in macs:
        leaf2.cmd("bridge fdb del %s dev p1 vlan 30 master" % mac)
    for mac in macs:
        expect(is_gone(leaf1, mac, 300), "%s is gone" % mac)


def test_a_full_table(leaves):
    """The device of the VNI 300 takes fewer MACs than leaf2 has. A MAC it
    refused has no row, in the bridge neither: frames to it are flooded."""
    leaf1, leaf2, _ = leaves
    macs = ["00:00:5e:00:55:%02x" % n for n in range(FEW + 1)]
    try:
        _, refused = fill(leaf1, leaf2, macs)
        for mac in refused:
            expect(
                rows_are(leaf1, mac, 300, "vxlan300", NO_ROWS), "refused %s" % mac, 15
            )
    finally:
        empty(leaf1, leaf2, macs)


def test_room_in_a_full_table(leaves):
    "The device of the VNI 300 refused MACs. Others go, and these get their rows."
    leaf1, leaf2, _ = leaves
    macs = ["00:00:5e:00:56:%02x" % n for n in range(FEW + 1)]
    try:
        taken, refused = fill(leaf1, leaf2, macs)
        empty(leaf1, leaf2, taken)
        wanted = remote_rows("vxlan300", LO[leaf2.name])

        def written():
            table = fdb(leaf1)
            return [
                mac
                for mac in refused
                if rows(leaf1, mac, 300, "vxlan300", table=table) != wanted
            ]

        # zebra asks again every 10 s
        topotest.expect_within(written, [], 12, "the refused MACs without their rows")
    finally:
        empty(leaf1, leaf2, macs)


def test_the_show_says_why_a_row_is_missing(leaves):
    """What zebra shows of the row of the VXLAN device and of the bridge: it
    stands, it was refused, none."""
    leaf1, leaf2, _ = leaves
    macs = ["00:00:5e:00:57:%02x" % n for n in range(FEW)]

    def open_rows():
        out = leaf1.vtysh_cmd("show evpn mac vni 300 json", isjson=True)
        return out.get("numVxlanRowsOpen")

    try:
        taken, refused = fill(leaf1, leaf2, macs)
        row = zebra_mac(leaf1, taken[0], 300)["vxlanRow"]
        assert row["state"] == "stands" and "errno" not in row, row
        assert "answeredSecondsAgo" in row, row
        row = zebra_mac(leaf1, taken[0], 300).get("bridgeRow")
        assert row and row["state"] == "stands" and "errno" not in row, row
        assert "answeredSecondsAgo" in row, row
        # without the device's row there is none that leads to it
        expect(
            zebra_says(leaf1, refused[0], 300, bridgeRow={"state": "none"}),
            "no bridge's row of %s" % refused[0],
        )
        row = zebra_mac(leaf1, refused[0], 300)["vxlanRow"]
        assert row["state"] in ("refused", "waiting"), row
        assert row["errno"] == errno.ENOSPC and row["error"], row
        assert row["state"] == "waiting" or row["nextTryMsecs"] <= 10000, row
        assert open_rows() == len(refused)
        host = "00:00:5e:00:57:ff"
        speak(leaf1, host, vlan=30)
        expect(is_here(leaf1, host, 300), "%s on p1" % host)
        shown = zebra_mac(leaf1, host, 300)
        assert shown["vxlanRow"] == shown["bridgeRow"] == {"state": "none"}, shown
        text = leaf1.vtysh_cmd("show evpn mac vni 300 mac %s" % refused[0])
        assert "No space left on device" in text, text
        assert "Bridge's entry: none" in text, text
        forget(leaf1, host, vlan=30)
    finally:
        empty(leaf1, leaf2, macs)


def held(leaf, *changes):
    """The changes, each with the check that says when it is made, while each
    message of the leaf's zebra to the kernel waits."""
    slow = SlowDataplane(leaf, HOLD)
    try:
        for change, check, what in changes:
            change()
            expect(check, what)
    finally:
        slow.stop()


def filters_are_looked_at(leaf):
    """zebra of leaf looks at the filters of its segments every 30 s, with several
    messages for each device. The next look is over, so none falls into what a
    test holds now."""

    def looked():
        return leaf.vtysh_cmd("show evpn es-filter json", isjson=True).get("seenTo")

    before = looked()
    expect(
        lambda: None if looked() != before else "no look since %s" % before,
        "a look at the filters",
        45,
    )


def test_a_host_comes_while_the_peers_row_is_written(leaves, device):
    """leaf2 has a host, and while zebra's rows for it are on their way to the
    kernel the host comes to leaf1's port."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:10"
    filters_are_looked_at(leaf1)
    held(
        leaf1,
        (
            lambda: speak(leaf2, mac),
            is_behind(leaf1, mac, 100, remoteVtep=LO["leaf2"]),
            "%s behind leaf2" % mac,
        ),
        (
            lambda: speak(leaf1, mac),
            is_here(leaf1, mac, 100, intf="p1"),
            "%s on p1" % mac,
        ),
    )
    here(leaf1, mac, 100, device)


def test_a_host_goes_while_its_leftover_is_removed(leaves, device):
    """A host of leaf2 comes to leaf1's port and is at leaf3 at once, while
    zebra's writes wait."""
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:11"
    speak(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2)
    held(
        leaf1,
        (
            lambda: speak(leaf1, mac),
            is_here(leaf1, mac, 100, intf="p1"),
            "%s on p1" % mac,
        ),
        (
            lambda: comes(leaf3, mac),
            is_behind(leaf1, mac, 100, remoteVtep=LO["leaf3"]),
            "%s behind leaf3" % mac,
        ),
    )
    behind(leaf1, mac, 100, device, leaf3)


def test_a_segment_between_two_vteps_at_once(leaves, device):
    """A host of leaf3 is behind the segment es2 for a moment and at leaf3
    again, while zebra's writes wait."""
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:12"
    speak(leaf3, mac)
    behind(leaf1, mac, 100, device, leaf3)
    held(
        leaf1,
        (
            lambda: comes(leaf2, mac, "es2"),
            is_behind(leaf1, mac, 100, remoteEs=ESI["es2"]),
            "%s behind the segment" % mac,
        ),
        (
            lambda: comes(leaf3, mac),
            is_behind(leaf1, mac, 100, remoteVtep=LO["leaf3"]),
            "%s behind leaf3" % mac,
        ),
    )
    behind(leaf1, mac, 100, device, leaf3)


def device_row(leaf, mac, device, vni, target, marks):
    "Somebody writes a row of mac on the VXLAN device alone, marked like zebra's."
    run(
        leaf,
        "bridge fdb add %s dev %s self %s%s %s"
        % (mac, device, target, source(leaf, device, vni), marks),
    )


def test_a_static_leftover_of_a_local_mac(leaves, device):
    """The VXLAN device has a static row to leaf2 for a host of leaf1's port. It
    is a leftover: the row goes, the host stays, and leaf2 keeps its route."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:20"
    speak(leaf1, mac)
    here(leaf1, mac, 100, device)
    expect(is_behind(leaf2, mac, 100, remoteVtep=LO["leaf1"]), "leaf2 knows %s" % mac)
    device_row(leaf1, mac, device, 100, "dst " + LO["leaf2"], "static sticky")
    stays(is_here(leaf1, mac, 100, intf="p1"), "%s on p1" % mac)
    stays(is_behind(leaf2, mac, 100, remoteVtep=LO["leaf1"]), "leaf2's %s" % mac, 2)
    topotest.expect_within(
        rows_are(leaf1, mac, 100, device, local_rows("p1")), None, 10, "the row goes"
    )


def test_a_group_leftover_of_a_local_mac(leaves, device):
    """The same with a row to the group of the segment es2, as one that was there
    before zebra started."""
    leaf1, _, _ = leaves
    mac = "00:00:5e:00:53:21"
    speak(leaf1, mac)
    here(leaf1, mac, 100, device)
    group = segment(leaf1, "es2")["nexthopGroup"]
    device_row(leaf1, mac, device, 100, "nhid %d" % group, "dynamic extern_learn")
    topotest.expect_within(
        rows_are(leaf1, mac, 100, device, local_rows("p1")), None, 10, "the row goes"
    )
    stays(is_here(leaf1, mac, 100, intf="p1"), "%s on p1" % mac, 2)


def test_a_mark_too_many_goes_with_the_next_change(leaves, device):
    """Somebody made the bridge's row of a peer's host static. The host moves
    to another peer: its rows are as if there had been none before."""
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:13"
    speak(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2)
    run(
        leaf1,
        "bridge fdb replace %s dev %s vlan 10 master static sticky" % (mac, device),
    )
    comes(leaf3, mac)
    behind(leaf1, mac, 100, device, leaf3)


def test_an_operators_row_on_the_vxlan_port(leaves, device):
    """The operator wrote a static row on the VXLAN device's port, without a
    destination. Then leaf2 has the MAC."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:14"
    run(leaf1, "bridge fdb add %s dev %s vlan 10 master static" % (mac, device))
    speak(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2)


def test_a_path_of_another_program(leaves, device):
    """Another program changes the UDP port of the device's row and nothing
    else, so frames for the host go to nobody. zebra puts its row back."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:15"
    speak(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2)
    run(
        leaf1,
        "bridge fdb replace %s dev %s dst %s port 4790 self%s dynamic extern_learn"
        % (mac, device, LO["leaf2"], source(leaf1, device, 100)),
    )
    wanted = remote_rows(device, LO["leaf2"])
    topotest.expect_within(
        rows_are(leaf1, mac, 100, device, wanted), None, 15, "zebra's row is back"
    )


def test_a_vni_changes_its_device(leaves, device):
    """The VNI 100 leaves the single device for one of its own on the same
    bridge and VLAN, and comes back."""
    if device != "vxlan0":
        pytest.skip("the VNI has a device of its own")
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:16"
    speak(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2)
    unmap_vni(leaf1, 100, 10)
    vxlan_device(leaf1, 100, "alone", port=4791)
    try:
        behind(leaf1, mac, 100, "alone", leaf2)
        moved = remote_rows("alone", LO["leaf2"])
        expect(
            rows_are(
                leaf1, mac, 100, "vxlan0", {"bridge": moved["bridge"], "device": []}
            ),
            "no row on vxlan0",
        )
    finally:
        run(leaf1, "ip link del alone")
        map_vni(leaf1, 100, 10)
    behind(leaf1, mac, 100, device, leaf2)


def exchange(leaf1, device, vlan_100, vlan_200):
    "The VNIs 100 and 200 have these VLANs, each had the other's."
    if device == "vxlan0":
        # the VLANs stay on the port, only what they are mapped to changes
        for vlan, vni in ((vlan_200, 100), (vlan_100, 200)):
            run(
                leaf1,
                "bridge vlan del vid %d dev vxlan0 tunnel_info id %d" % (vlan, vni),
            )
        for vlan, vni in ((vlan_100, 100), (vlan_200, 200)):
            run(
                leaf1,
                "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vlan, vni),
            )
        return
    was = ((100, vlan_200), (200, vlan_100))
    if by_vni(leaf1, device):
        for vni, old in was:
            unmap_vni(leaf1, vni, old, "vxlan%d" % vni)
    for vni, vlan in ((100, vlan_100), (200, vlan_200)):
        map_vni(leaf1, vni, vlan, "vxlan%d" % vni)
    if not by_vni(leaf1, device):
        for vni, old in was:
            unmap_vni(leaf1, vni, old, "vxlan%d" % vni)


def test_two_vnis_exchange_their_vlans(leaves, device):
    "The VNIs 100 and 200 have the same MAC behind different leaves."
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:0e"
    speak(leaf2, mac, vlan=10)
    speak(leaf3, mac, vlan=20)
    behind(leaf1, mac, 100, device, leaf2)
    behind(leaf1, mac, 200, device_of(device, 200), leaf3)
    try:
        exchange(leaf1, device, 20, 10)
        for look in (expect, stays):
            for vni, vlan, leaf in ((100, 20, leaf2), (200, 10, leaf3)):
                name = device_of(device, vni)
                wanted = remote_rows(name, LO[leaf.name])
                look(
                    rows_are(leaf1, mac, vni, name, wanted, vlan),
                    "the rows of the VNI %d in the VLAN %d" % (vni, vlan),
                )
    finally:
        exchange(leaf1, device, 10, 20)
    behind(leaf1, mac, 100, device, leaf2)
    behind(leaf1, mac, 200, device_of(device, 200), leaf3)


def test_a_hosts_port_goes_to_another_bridge(leaves, device):
    """The operator wrote a static row on leaf1's port, then the port goes to a
    bridge without a VNI. The kernel tells the end of the row behind that of the
    port. The host is not kept, here or at a peer, and nothing is written to the
    other bridge. The next one with its MAC comes to leaf2."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:1b"
    run(leaf1, "bridge fdb add %s dev p1 vlan 10 master static" % mac)
    expect(is_here(leaf1, mac, 100, intf="p1"), "%s on p1" % mac)
    expect(
        is_behind(leaf2, mac, 100, remoteVtep=LO["leaf1"]),
        "%s behind leaf1 at leaf2" % mac,
    )
    try:
        run(
            leaf1,
            "ip link add br9 type bridge vlan_filtering 1 vlan_default_pvid 0",
            "ip link set br9 up",
            "ip link set p1 master br9",
            "bridge vlan add vid 10 dev p1",
        )
        nowhere(leaf1, mac, 100, device)
        others = [r for r in fdb(leaf1) if r["mac"] == mac]
        assert not others, "rows of %s in the other bridge: %s" % (mac, others)
        expect(is_gone(leaf2, mac, 100), "%s is gone at leaf2" % mac)
        speak(leaf2, mac)
        behind(leaf1, mac, 100, device, leaf2)
    finally:
        run(leaf1, "ip link set p1 master br0", "ip link del br9")
        for vlan in list(VLAN.values()) + [SPARE_VLAN]:
            run(leaf1, "bridge vlan add vid %d dev p1" % vlan)


def test_a_host_speaks_after_an_exchange(leaves, device):
    """The VNIs 100 and 200 exchanged their VLANs: each hears the hosts of its
    own. The last test: a VNI that lost its VLAN hears none any more."""
    leaf1, _, _ = leaves
    mac = "00:00:5e:00:53:1a"
    try:
        exchange(leaf1, device, 20, 10)
        for vlan, vni in ((20, 100), (10, 200)):
            speak(leaf1, mac, vlan=vlan)
            expect(
                is_here(leaf1, mac, vni, intf="p1"),
                "%s in the VLAN %d of the VNI %d" % (mac, vlan, vni),
            )
    finally:
        exchange(leaf1, device, 10, 20)
