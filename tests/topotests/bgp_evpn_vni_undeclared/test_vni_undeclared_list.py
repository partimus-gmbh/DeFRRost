#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The list of the VNIs nobody declares, in show evpn json and in the services
tree. Both are compared with what the case has made in the kernel. The devices
are in conftest.py.
"""

import json
import os
import re
import signal
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.mgmt_edit import SERVICES, SERVICES_TOP
from lib.topogen import get_topogen
from lib.topolog import logger
from vni_undeclared_common import (
    CARRIED,
    LIST,
    bridge_domain,
    device_commands,
    edit,
    expect,
    expect_list,
    expect_logged,
    kill,
    log,
    no_bridge_domain,
    not_known,
    quiet,
    restore_daemons,
    run,
    served,
    show_evpn,
    single_device_commands,
    start,
    vlan_commands,
    vnis,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


# A list is computed when it is asked for: what a commit or a device for one
# VNI changes is there at once. A single device is read a while later.
AT_ONCE = 5
ZEBRA_PID = "/var/run/frr/zebra.pid"
# what show evpn json may have while EVPN is off
WHILE_OFF = {
    "numVnis",
    "numL2Vnis",
    "numL3Vnis",
    "undeclaredVnis",
    "undeclaredVnisReason",
    "undeclaredUnknownDevices",
}


def test_list(r1):
    "All that is carried but 100, of a bridge domain, and 3001, of a tenant."
    expect_list(r1, LIST, "the VNIs nobody declares")
    assert not not_known(r1), "every device is seen"


def test_follows_a_device(r1):
    "A device for one VNI: down, in no bridge, renamed and gone."
    expect_list(r1, LIST, "before")
    run(r1, device_commands(210, bridge=False) + ["ip link set dev vxlan210 down"])
    expect_list(r1, {**LIST, 210: ["vxlan210"]}, "down and in no bridge", AT_ONCE)
    run(r1, ["ip link set dev vxlan210 name other210"])
    expect_list(r1, {**LIST, 210: ["other210"]}, "renamed", AT_ONCE)
    run(r1, ["ip link del dev other210"])
    expect_list(r1, LIST, "deleted", AT_ONCE)


def test_two_devices_are_one_entry(r1):
    "A VNI on two devices for one VNI and on a single device."
    second = "ip link add vxlan211b type vxlan id 211 dstport 4801 local 10.0.0.1"
    single = single_device_commands("vxlan1", "br1", 4791)
    single += vlan_commands("vxlan1", "br1", 20, 211)
    run(r1, device_commands(211) + [second] + single)
    want = {**LIST, 211: ["vxlan1", "vxlan211", "vxlan211b"]}
    expect_list(r1, want, "a VNI on three devices")


def test_declared_later_and_no_longer(r1):
    """Each VNI gets a bridge domain, and the last one leaves an empty list. Then
    the bridge domains go."""
    names = {vni: "bd%d" % vni for vni in LIST}
    edit(r1, [bridge_domain(name, vni) for vni, name in names.items()])
    expect_list(r1, {}, "all are declared", AT_ONCE)
    assert "undeclaredVnis" not in show_evpn(r1), "an empty list is left out"
    edit(r1, [no_bridge_domain(names[200])])
    expect_list(r1, {200: LIST[200]}, "one declaration is gone", AT_ONCE)
    edit(r1, [no_bridge_domain(name) for vni, name in names.items() if vni != 200])
    expect_list(r1, LIST, "all are gone", AT_ONCE)


def test_declaration_with_another_vni(r1):
    "A bridge domain and a tenant change their VNI: the old one is in the list."
    l3vni = "/frr-vrf:vrf[name='red']/frr-services:l3vpn/domain[name='dc']/evpn/l3vni"
    try:
        edit(r1, [bridge_domain("bd100", 200)])
        want = {vni: CARRIED[vni] for vni in (100, 301, 302, 303)}
        expect_list(r1, want, "the bridge domain has 200", AT_ONCE)
        edit(r1, [("merge", l3vni, {"frr-services:l3vni": 301})])
        want = {vni: CARRIED[vni] for vni in (100, 302, 303, 3001)}
        expect_list(r1, want, "the tenant has 301", AT_ONCE)
    finally:
        edit(r1, [bridge_domain("bd100", 100)])
        edit(r1, [("merge", l3vni, {"frr-services:l3vni": 3001})])
    expect_list(r1, LIST, "both have their own again", AT_ONCE)


def test_transport_disabled(r1):
    "zebra serves no bridge domain: declared is declared all the same."
    transport = {"vxlan": {"admin-state": "disable"}}
    domain = {"domain": [{"name": "dc", "transport": transport}]}
    edit(r1, [("merge", SERVICES, {SERVICES_TOP: domain})])
    try:
        expect(lambda: vnis(r1) & {"100"}, set(), "the VNI 100")
        expect_list(r1, LIST, "the transport is disabled")
    finally:
        leaf = "/domain[name='dc']/transport/vxlan/admin-state"
        edit(r1, [("remove", SERVICES + leaf, None)])


def test_bgpd_not_started(r1):
    "A new zebra without a bgpd: it has the configuration, so declared is declared."
    try:
        kill(r1, ["bgpd", "zebra"])
        start(r1, ["zebra"])
        expect_list(r1, LIST, "without bgpd")
        expect(lambda: vnis(r1), {"100", "3001"}, "the VNIs zebra serves")
        expect_list(r1, LIST, "without bgpd, EVPN is on")
    finally:
        restore_daemons(r1)


def test_evpn_off(r1):
    """The domain gets an underlay VRF that the kernel does not have: EVPN is off
    and zebra serves nothing. Declared is declared all the same."""
    neighbor = "/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address='10.0.0.2']"
    session = {"address": "10.0.0.2", "address-family": {"l2vpn-evpn": {}}}
    session["address-family"]["l2vpn-evpn"]["admin-state"] = "enable"
    away = "/frr-vrf:vrf[name='away']"

    def underlay(name):
        domain = {"domain": [{"name": "dc", "underlay-vrf": name}]}
        return ("merge", SERVICES, {SERVICES_TOP: domain})

    # only a neighbor of the underlay can have the family
    edit(
        r1,
        [
            ("merge", away, {"frr-vrf:vrf": [{"name": "away", "type": "underlay"}]}),
            ("remove", neighbor + "/address-family/l2vpn-evpn", None),
            underlay("away"),
        ],
    )
    try:
        expect(lambda: set(show_evpn(r1)) - WHILE_OFF, set(), "EVPN is off")
        assert not served(r1), "zebra serves nothing"
        expect_list(r1, LIST, "EVPN is off")
    finally:
        edit(
            r1,
            [
                underlay("default"),
                ("merge", neighbor, {"frr-bgp:neighbor": [session]}),
                ("remove", away, None),
            ],
        )
    expect(lambda: vnis(r1), {"100", "3001"}, "the VNIs zebra serves")


def test_single_device_in_no_bridge(r1):
    "It has no VLAN there, so it carries nothing, and zebra knows that."
    single = single_device_commands("vxlan1", "br1", 4791)
    run(r1, single + vlan_commands("vxlan1", "br1", 21, 321, 3))
    want = {**LIST, 321: ["vxlan1"], 322: ["vxlan1"], 323: ["vxlan1"]}
    expect_list(r1, want, "in its bridge")
    run(r1, ["ip link set dev vxlan1 nomaster"])
    expect_list(r1, LIST, "in no bridge")
    assert "vxlan1" not in not_known(r1), "in no bridge"


def test_single_device_moves(r1):
    """It moves to another bridge and has the same VNIs there. zebra sees all of
    it at once: until it has read the port again the device is not known, and
    no show leaves the VNIs out without that."""
    single = single_device_commands("vxlan1", "br1", 4791)
    run(r1, single + vlan_commands("vxlan1", "br1", 21, 321, 3))
    want = {**LIST, 321: ["vxlan1"], 322: ["vxlan1"], 323: ["vxlan1"]}
    expect_list(r1, want, "in its first bridge")

    def known(data):
        "Whether an answer has vxlan1's VNIs. Else it has to say that it is not known."
        entries = {e["vni"]: e["devices"] for e in data.get("undeclaredVnis", [])}
        found = {vni for vni in entries if "vxlan1" in entries[vni]}
        unknown = "vxlan1" in data.get("undeclaredUnknownDevices", [])
        assert found == (set() if unknown else {321, 322, 323}), data
        return not unknown

    move = ["ip link add br2 type bridge stp_state 0 vlan_filtering 1"]
    move += ["ip link set dev br2 up", "ip link set dev vxlan1 master br2"]
    move += ["bridge link set dev vxlan1 vlan_tunnel on"]
    move += vlan_commands("vxlan1", "br2", 21, 321, 3)
    asked = []
    assert r1.signal_locked_pidfile(ZEBRA_PID, signal.SIGSTOP)
    try:
        # they wait for zebra and are answered as soon as it goes on
        for _ in range(12):
            show = ["vtysh", "-c", "show evpn json"]
            asked.append(r1.popen(show, stdout=subprocess.PIPE))
        run(r1, move)
    finally:
        assert r1.signal_locked_pidfile(ZEBRA_PID, signal.SIGCONT)
    outputs = [process.communicate(timeout=60)[0] for process in asked]
    waited = [known(json.loads(output)) for output in outputs].count(False)
    logger.info("%d of %d shows did not know the device", waited, len(outputs))
    expect(lambda: known(show_evpn(r1)), True, "the port is read")
    expect_list(r1, want, "in its second bridge")


def test_not_seen_yet(r1):
    """A VLAN with the tunnel id 0 makes a port unreadable. Before the first
    answer the device is not known, and its VNIs are in neither the list nor the
    log. Behind it they stay, whatever the next reads say."""
    no_vni = "bridge vlan add dev vxlan1 vid 24 tunnel_info id 0"
    readable = [
        "bridge vlan del dev vxlan1 vid 24",
        "bridge vlan add dev vxlan1 vid 24",
    ]
    commands = ["ip link add br1 type bridge stp_state 0 vlan_filtering 1"]
    commands += [
        "ip link add vxlan1 type vxlan dstport 4791 local 10.0.0.1 nolearning external",
        "ip link set dev br1 up",
        "ip link set dev vxlan1 up",
        "bridge vlan add vid 24 dev br1 self",
        "ip link set dev vxlan1 master br1",
        "bridge link set dev vxlan1 vlan_tunnel on",
        "bridge vlan add dev vxlan1 vid 24",
        no_vni,
    ]
    commands += vlan_commands("vxlan1", "br1", 21, 331, 3)
    quiet()
    since = len(log(r1))
    # zebra sees all of it at once, or its first answer is of a readable port
    assert r1.signal_locked_pidfile(ZEBRA_PID, signal.SIGSTOP)
    try:
        run(r1, commands + device_commands(330))
    finally:
        assert r1.signal_locked_pidfile(ZEBRA_PID, signal.SIGCONT)
    other = {**LIST, 330: ["vxlan330"]}
    expect_list(r1, other, "the port is not seen yet")
    assert not_known(r1) == ["vxlan1"], "the port is not seen yet"
    expect_logged(r1, since, [330], "the port is not seen yet")
    assert not_known(r1) == ["vxlan1"], "the port is not seen yet, two looks later"

    since = len(log(r1))
    run(r1, readable)
    want = {**other, 331: ["vxlan1"], 332: ["vxlan1"], 333: ["vxlan1"]}
    expect_list(r1, want, "the port is seen")
    assert not not_known(r1), "the port is seen"
    expect_logged(r1, since, [331, 332, 333], "the port is seen")

    run(r1, [no_vni])

    def asked_again():
        out = json.loads(r1.vtysh_cmd("show evpn device json"))
        port = {device["name"]: device for device in out["devices"]}["vxlan1"]["port"]
        return port["askedAgain"] is not None and port["unreadable"] is not None

    expect(asked_again, True, "an answer that cannot be read")
    expect_list(r1, want, "what was last seen stays")
    assert not not_known(r1), "what was last seen stays"


def test_text_is_cut(r1):
    "The text of the show has the number and 32 VNIs at most."
    single = single_device_commands("vxlan1", "br1", 4791)
    run(r1, single + vlan_commands("vxlan1", "br1", 101, 5001, 40))
    want = {**LIST, **{vni: ["vxlan1"] for vni in range(5001, 5041)}}
    expect_list(r1, want, "44 VNIs")
    text = r1.vtysh_cmd("show evpn")
    assert "Undeclared VNIs: 44" in text, text
    rows = re.findall(r"^\s+(\d+)\b.*\bvxlan(?:\d+)", text, re.MULTILINE)
    assert [int(vni) for vni in rows] == sorted(want)[:32], text
    assert "and 12 more" in text, text


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
