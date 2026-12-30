#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
leaf1 has no port of the segment es1, and leaf2 has one. The MACs of the
segment's hosts go by the segment's nexthop group at leaf1 then, on every form
of VXLAN device, and nothing has to be configured for it. They are back on the
port when it is back. Without a port leaf1 hears no host of the segment, so it
calls none of them active.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from fdb_rows_cases import (  # noqa: E402, F401
    change_vlan,
    here,
    leaves,
    segment,
    segments_are_known,
    test_the_configuration_loads,
)
from fdb_rows_common import (  # noqa: E402
    NO_ROWS,
    SPARE_VLAN,
    VLAN,
    carrier,
    expect,
    is_behind,
    is_here,
    local_rows,
    remote_rows,
    rows_are,
    run,
    speak,
    start,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# seconds in which the rows follow the port
SOON = 10


@pytest.fixture(scope="module", params=["own", "svd"])
def tgen(request):
    "The topology with leaf1 in the mode."
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(request.module, request.param)
    tgen.fdb_rows_mode = request.param
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def device(tgen):
    "leaf1's VXLAN device of the VNI 100."
    return "vxlan0" if tgen.fdb_rows_mode == "svd" else "vxlan100"


def join_bridge(leaf1):
    "The bond es1 is a port of the bridge, in all VLANs."
    run(leaf1, "ip link set es1 master br0 addrgenmode none")
    for vlan in list(VLAN.values()) + [SPARE_VLAN]:
        run(leaf1, "bridge vlan add vid %d dev es1" % vlan)


def make_bond(leaf1, mode="active-backup"):
    "The bond es1 with its member, as at the start."
    run(
        leaf1,
        "ip link add es1 type bond mode %s miimon 50" % mode,
        "ip link set es1m down",
        "ip link set es1m master es1",
    )
    join_bridge(leaf1)
    run(leaf1, "ip link set es1 up", "ip link set es1m up")


def link(leaf, up):
    "A check: the segment es1 is up at leaf, or down."

    def check():
        entry = segment(leaf, "es1") or {}
        if ("operUp" in entry.get("flags", [])) == up:
            return None
        return "es1 is %s" % json.dumps(entry)

    return check


def by_the_group(leaf1, mac, device, what, vlan=None):
    "Both rows of mac lead to the segment's group."
    topotest.expect_within(
        rows_are(leaf1, mac, 100, device, remote_rows(device, "group"), vlan),
        None,
        SOON,
        "%s goes by the group, %s" % (mac, what),
    )


def on_the_port(leaves, mac, device):
    "leaf2 has the host on es1, so leaf1 has it there too."
    leaf1, leaf2, _ = leaves
    speak(leaf2, mac, port="es1")
    here(leaf1, mac, 100, device, "es1", static=True)


@pytest.mark.parametrize("lost", ["member", "bond"])
def test_the_link_goes(leaves, device, lost):
    "The bond's member goes down, or the bond itself."
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:%02x" % (0x60 + (lost == "bond"))
    port = "es1m" if lost == "member" else "es1"
    on_the_port(leaves, mac, device)
    run(leaf1, "ip link set %s down" % port)
    try:
        expect(link(leaf1, False), "es1 is down")
        by_the_group(leaf1, mac, device, "the %s is down" % lost)
    finally:
        run(leaf1, "ip link set %s up" % port)
    expect(link(leaf1, True), "es1 is up")
    here(leaf1, mac, 100, device, "es1", static=True)
    segments_are_known(leaf1)


def test_the_port_leaves_the_bridge(leaves, device):
    "The bond has its link and is no port of the bridge."
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:62"
    on_the_port(leaves, mac, device)
    run(leaf1, "ip link set es1 nomaster")
    try:
        by_the_group(leaf1, mac, device, "es1 is in no bridge")
    finally:
        join_bridge(leaf1)
    here(leaf1, mac, 100, device, "es1", static=True)
    segments_are_known(leaf1)


def test_the_port_leaves_the_vlan(leaves, device):
    "The bond is up and in the bridge, and no member of the VLAN of the VNI 100."
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:6a"
    on_the_port(leaves, mac, device)
    run(leaf1, "bridge vlan del vid 10 dev es1")
    try:
        by_the_group(leaf1, mac, device, "es1 is not in the VLAN")
    finally:
        run(leaf1, "bridge vlan add vid 10 dev es1")
    here(leaf1, mac, 100, device, "es1", static=True)


def test_the_bond_is_deleted(leaves, device):
    "The interface of the segment ends while zebra runs, and comes back."
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:63"
    on_the_port(leaves, mac, device)
    run(leaf1, "ip link del es1")
    try:
        by_the_group(leaf1, mac, device, "es1 is deleted")
    finally:
        make_bond(leaf1)
    expect(link(leaf1, True), "es1 is up", 60)
    here(leaf1, mac, 100, device, "es1", static=True)
    segments_are_known(leaf1)


def test_a_host_comes_while_the_link_is_down(leaves, device):
    "leaf1 hears of the host from leaf2 when it has no port already."
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:64"
    carrier(leaf1, "es1", False)
    try:
        expect(link(leaf1, False), "es1 is down")
        speak(leaf2, mac, port="es1")
        expect(is_here(leaf1, mac, 100), "leaf1 knows %s" % mac)
        by_the_group(leaf1, mac, device, "es1 was down before")
    finally:
        carrier(leaf1, "es1", True)
    here(leaf1, mac, 100, device, "es1", static=True)
    segments_are_known(leaf1)


def test_a_host_heard_here_is_not_called_active(leaves, device):
    """Both leaves have heard the host. leaf1 loses its link: the host is not
    active there any more, and is again when it speaks behind the port that is
    back."""
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:65"
    on_the_port(leaves, mac, device)
    speak(leaf1, mac, port="es1")
    expect(is_here(leaf1, mac, 100, localInactive=None), "%s speaks to leaf1" % mac)
    carrier(leaf1, "es1", False)
    try:
        expect(link(leaf1, False), "es1 is down")
        topotest.expect_within(
            is_here(leaf1, mac, 100, localInactive=True),
            None,
            SOON,
            "%s is not active without the port" % mac,
        )
    finally:
        carrier(leaf1, "es1", True)
    expect(link(leaf1, True), "es1 is up")
    here(leaf1, mac, 100, device, "es1", static=True)
    expect(is_here(leaf1, mac, 100, localInactive=True), "%s is silent" % mac)
    speak(leaf1, mac, port="es1")
    expect(is_here(leaf1, mac, 100, localInactive=None), "%s speaks again" % mac)
    segments_are_known(leaf1)


@pytest.mark.parametrize("lost", ["bridge", "vlan"])
def test_no_port_no_activity(leaves, device, lost):
    """Both leaves have heard the host. leaf1's port leaves the bridge, or the
    VLAN of the host, and keeps its link: the host is not active there, and is
    again when it speaks behind the port that is back."""
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:%02x" % (0x6B + (lost == "vlan"))
    on_the_port(leaves, mac, device)
    speak(leaf1, mac, port="es1")
    expect(is_here(leaf1, mac, 100, localInactive=None), "%s speaks to leaf1" % mac)
    if lost == "bridge":
        run(leaf1, "ip link set es1 nomaster")
    else:
        run(leaf1, "bridge vlan del vid 10 dev es1")
    try:
        topotest.expect_within(
            is_here(leaf1, mac, 100, localInactive=True),
            None,
            SOON,
            "%s is not active without the port" % mac,
        )
    finally:
        if lost == "bridge":
            join_bridge(leaf1)
        else:
            run(leaf1, "bridge vlan add vid 10 dev es1")
    here(leaf1, mac, 100, device, "es1", static=True)
    expect(is_here(leaf1, mac, 100, localInactive=True), "%s is silent" % mac)
    speak(leaf1, mac, port="es1")
    expect(is_here(leaf1, mac, 100, localInactive=None), "%s speaks again" % mac)
    segments_are_known(leaf1)


def test_the_vni_changes_its_vlan_without_the_link(leaves, device):
    """The VNI 100 goes to another VLAN while es1 has no link: the rows follow
    there. The port that comes back has the host in that VLAN."""
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:6d"
    on_the_port(leaves, mac, device)
    carrier(leaf1, "es1", False)
    try:
        expect(link(leaf1, False), "es1 is down")
        by_the_group(leaf1, mac, device, "the VNI is in its VLAN")
        change_vlan(leaf1, device, 10, SPARE_VLAN)
        by_the_group(leaf1, mac, device, "the VNI is in another VLAN", SPARE_VLAN)
        carrier(leaf1, "es1", True)
        expect(link(leaf1, True), "es1 is up")
        expect(
            rows_are(
                leaf1, mac, 100, device, local_rows("es1", static=True), SPARE_VLAN
            ),
            "%s is on the port in the other VLAN" % mac,
        )
    finally:
        carrier(leaf1, "es1", True)
        change_vlan(leaf1, device, SPARE_VLAN, 10)
    here(leaf1, mac, 100, device, "es1", static=True)
    segments_are_known(leaf1)


@pytest.fixture
def no_uplink(leaves):
    """The one uplink of leaf1 that counts, a device beside the real one, is down:
    zebra holds es1's member. It is up again behind the test."""
    leaf1 = leaves[0]
    run(leaf1, "ip link add upl0 type dummy")
    leaf1.vtysh_cmd("configure terminal\ninterface upl0\n evpn mh uplink")
    yield "upl0"
    leaf1.vtysh_cmd("configure terminal\ninterface upl0\n no evpn mh uplink")
    # the test has stored it, and the next start of a daemon reads the file
    leaf1.vtysh_cmd("write memory")
    run(leaf1, "ip link del upl0")
    expect(link(leaf1, True), "es1 is up without an uplink that counts", 60)


@pytest.fixture
def lacp(leaves):
    "es1 of leaf1 is a bond with LACP: its hosts can be told to use another node."
    leaf1 = leaves[0]
    run(leaf1, "ip link del es1")
    make_bond(leaf1, "802.3ad")
    # nobody answers here, and zebra waits 10 s for that
    expect(link(leaf1, True), "es1 is up with LACP", 60)
    yield
    run(leaf1, "ip link del es1")
    make_bond(leaf1)
    expect(link(leaf1, True), "es1 is up as before", 60)
    segments_are_known(leaf1)


def test_zebra_starts_and_holds_the_port(
    tgen, leaves, device, lacp, no_uplink
):  # pylint: disable=unused-argument
    """zebra keeps the hosts off the segment's port itself, before its start and behind it,
    and the link of the port is up all the time. The host goes by the group for that time.
    """
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:6e"
    run(leaf1, "ip link set %s up" % no_uplink)
    expect(link(leaf1, True), "es1 is up with an uplink")
    on_the_port(leaves, mac, device)
    run(leaf1, "ip link set %s down" % no_uplink)

    def held():
        "By zebra and by its filter at the member, with a link that is up."
        entry = json.loads(leaf1.run("ip -j link show dev es1m"))[0]
        rows = json.loads(leaf1.run("tc -j filter show dev es1m egress") or "[]")
        why = (segment(leaf1, "es1") or {}).get("linkHeldFor")
        good = why == "uplinks-down" and rows and "UP" in entry["flags"]
        return None if good else "%s, %s, %s" % (why, rows, entry["flags"])

    expect(held, "zebra keeps the hosts off es1m")
    leaf1.vtysh_cmd("write memory")
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    start_router_daemons(tgen, "leaf1", ["zebra"])
    segments_are_known(leaf1)
    expect(link(leaf1, False), "es1 is down")
    expect(is_here(leaf1, mac, 100), "leaf1 knows %s again" % mac)
    by_the_group(leaf1, mac, device, "zebra has just started")
    assert held() is None, "the hosts were let in before the look at the rows"
    run(leaf1, "ip link set %s up" % no_uplink)
    expect(link(leaf1, True), "the uplink is good again")
    here(leaf1, mac, 100, device, "es1", static=True)


def test_the_last_peer_goes(leaves, device):
    """leaf1 has no link, then leaf2 loses its own: no group is left, and the
    host has no row. leaf1's link comes back first: the host is on the port."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:66"
    # the host stays known from its peer for longer than the test
    leaf1.vtysh_cmd("configure terminal\nevpn mh mac-holdtime 600")
    try:
        on_the_port(leaves, mac, device)
        carrier(leaf1, "es1", False)
        expect(link(leaf1, False), "es1 is down at leaf1")
        carrier(leaf2, "es1", False)
        expect(link(leaf2, False), "es1 is down at leaf2")

        def no_group():
            entry = segment(leaf1, "es1")
            active = "nexthopGroupActive" in entry.get("flags", [])
            return "es1 has its group" if active else None

        expect(no_group, "leaf1 has no peer on es1")
        expect(is_here(leaf1, mac, 100), "leaf1 keeps %s" % mac)
        topotest.expect_within(
            rows_are(leaf1, mac, 100, device, NO_ROWS),
            None,
            SOON,
            "%s has no row without a group" % mac,
        )
        carrier(leaf1, "es1", True)
        expect(link(leaf1, True), "es1 is up at leaf1")
        here(leaf1, mac, 100, device, "es1", static=True)
    finally:
        carrier(leaf1, "es1", True)
        carrier(leaf2, "es1", True)
        leaf1.vtysh_cmd("configure terminal\nevpn mh mac-holdtime 2")
    segments_are_known(leaf1)


@pytest.mark.parametrize("daemons", [["bgpd"], ["zebra"]], ids=["bgpd", "zebra"])
def test_a_restart_without_the_link(tgen, leaves, device, daemons):
    "A daemon of leaf1 is killed and starts again while es1 has no link."
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:%02x" % (0x67 + (daemons == ["zebra"]))
    on_the_port(leaves, mac, device)
    carrier(leaf1, "es1", False)
    try:
        expect(link(leaf1, False), "es1 is down")
        kill_router_daemons(tgen, "leaf1", daemons, save_config=False)
        start_router_daemons(tgen, "leaf1", daemons)
        segments_are_known(leaf1)
        expect(is_here(leaf1, mac, 100), "leaf1 knows %s again" % mac)
        by_the_group(leaf1, mac, device, "%s is back" % daemons[0])
    finally:
        carrier(leaf1, "es1", True)
    expect(link(leaf1, True), "es1 is up")
    here(leaf1, mac, 100, device, "es1", static=True)
    segments_are_known(leaf1)


def test_the_bond_is_missing_at_the_start(tgen, leaves, device):
    """zebra starts with the segment configured and without its interface. The
    host goes by the group, whether zebra calls the segment its own or not."""
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:69"
    on_the_port(leaves, mac, device)
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    run(leaf1, "ip link del es1")
    try:
        start_router_daemons(tgen, "leaf1", ["zebra"])
        segments_are_known(leaf1)

        def known():
            if is_here(leaf1, mac, 100)() and is_behind(leaf1, mac, 100)():
                return "leaf1 does not know %s" % mac
            return None

        expect(known, "leaf1 knows %s again" % mac)
        by_the_group(leaf1, mac, device, "es1 is missing")
    finally:
        make_bond(leaf1)
    expect(link(leaf1, True), "es1 is up", 60)
    here(leaf1, mac, 100, device, "es1", static=True)
    segments_are_known(leaf1)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
