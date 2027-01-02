#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Static EVPN IP prefix routes (RT-5) of l3vpn default: the rd lists of
address-family/l2vpn-evpn/network. r1 originates them, r3 receives them
in L2VPN EVPN over its IPv4 session, r2 over its IPv6 session.

- An entry made: r3 has the route under its RD with its label (VNI),
  gateway IP and router MAC.
- The next hop is r1's address on each session, of its family: 192.0.2.1
  at r3, 2001:db8:1::1 at r2.
- Each leaf changed in place: the label, the gateway IP, the router MAC;
  the overlay index from the gateway IP to the ESI (r1's path has the
  ESI, r3's no gateway IP); the router MAC removed.
- An IPv6 entry of an rd-ipv4 RD with an Ethernet tag and an IPv4 entry
  of an rd-as4 RD beside it; one entry removed, the others stay.
- r1's bgpd restarted: r3 has every entry again as the tree has it.
- The network container removed: r3 has none of them.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_lib import BGP, MODULE, established
from lib.mgmt_edit import edit_ok, edits_ok
from lists_lib import R2_V6, R3, start, up, vtysh_json
from scalars_lib import commit, family, remove, restart_bgpd, wait_for

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r2", "r3")
R1 = "192.0.2.1"
R1_V6 = "2001:db8:1::1"

RD_A = "65007:7"
PREFIX_A = "10.71.1.0/24"
KEY_A = "[5]:[0]:[24]:[10.71.1.0]"
PATH_A = (
    "l2vpn-evpn/network/rd-as2[administrator='65007'][assigned-number='7']"
    "[ethernet-tag='0'][prefix='%s']" % PREFIX_A
)

RD_B = "192.0.2.1:3"
PREFIX_B = "2001:db8:71::/64"
KEY_B = "[5]:[5]:[64]:[2001:db8:71::]"

RD_C = "70000:2"
PREFIX_C = "10.72.1.0/24"
KEY_C = "[5]:[0]:[24]:[10.72.1.0]"
PATH_C = (
    "l2vpn-evpn/network/rd-as4[administrator='70000'][assigned-number='2']"
    "[ethernet-tag='0'][prefix='%s']" % PREFIX_C
)

ESI = "00:11:22:33:44:55:66:77:88:99"
MAC = "00:11:22:33:44:55"
MAC2 = "00:11:22:33:44:66"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def entry_a(**leaves):
    "The entry of PREFIX_A under RD_A with leaves."
    entry = {
        "administrator": 65007,
        "assigned-number": 7,
        "ethernet-tag": 0,
        "prefix": PREFIX_A,
    }
    entry.update(leaves)
    return {"network": {"rd-as2": [entry]}}


def evpn_path(router, rd, key):
    "router's first path of the EVPN route key under rd, None where it has none."
    out = vtysh_json(router, "show bgp l2vpn evpn route rd %s json" % rd)
    paths = out.get(rd, {}).get(key, {}).get("paths", [])
    for path in paths:
        if isinstance(path, list) and path:
            return path[0]
        if isinstance(path, dict):
            return path
    return None


def r3_route_is(r3, rd, key, want):
    """A check: r3's route key under rd has the values of want (vni,
    gateway IP, the router MAC in its extended communities, None: absent);
    want None: r3 has no such route."""

    def check():
        path = evpn_path(r3, rd, key)
        if want is None:
            return None if path is None else "r3 still has %s %s" % (rd, key)
        if path is None:
            return "r3 has no %s %s" % (rd, key)
        rmacs = [
            word[len("Rmac:") :]
            for word in path.get("extendedCommunity", {}).get("string", "").split()
            if word.startswith("Rmac:")
        ]
        got = {
            "vni": path.get("vni"),
            "gatewayIP": path.get("gatewayIP"),
            "rmac": rmacs[0] if rmacs else None,
        }
        if got != want:
            return "r3 has %s %s with %s, not %s" % (rd, key, got, want)
        return None

    return check


def r1_esi_is(r1, rd, key, want):
    "A check: r1's own path of key under rd carries the ESI want."

    def check():
        path = evpn_path(r1, rd, key)
        got = path.get("esi") if path else None
        return None if got == want else "r1's %s %s has the ESI %s" % (rd, key, got)

    return check


def next_hop_is(router, rd, key, want):
    "A check: router's path of key under rd has the one next hop want."

    def check():
        path = evpn_path(router, rd, key)
        if path is None:
            return "%s has no %s %s" % (router.name, rd, key)
        got = [nh.get("ip") for nh in path.get("nexthops", [])]
        if got != [want]:
            return "%s has %s %s with the next hops %s, not %s" % (
                router.name,
                rd,
                key,
                got,
                want,
            )
        return None

    return check


def want(label, gateway=None, rmac=None):
    """What r3 shows of a route with label, gateway and rmac. The label is
    an MPLS label (bottom of stack set) in the 3 octets that r3's EVPN show
    reads as a VNI."""
    return {"vni": str(label << 4 | 1), "gatewayIP": gateway, "rmac": rmac}


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    evpn = {"address-family": {"l2vpn-evpn": {"admin-state": "enable"}}}
    edit_ok(r3, "merge", BGP, {MODULE: {"neighbor": [dict(address=R1, **evpn)]}})
    edit_ok(r2, "merge", BGP, {MODULE: {"neighbor": [dict(address=R1_V6, **evpn)]}})
    peers = [dict(address=R3, **evpn), dict(address=R2_V6, **evpn)]
    edit_ok(r1, "merge", BGP, {MODULE: {"neighbor": peers}})
    wait_for(established(r3, R1), "r3 never reached r1 with EVPN")
    wait_for(established(r2, R1_V6), "r2 never reached r1 with EVPN")


def test_an_entry_and_each_leaf_changed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]

    first = {"label": 10, "gateway-ip": "10.71.1.1", "router-mac": MAC}
    commit(r1, family("l2vpn-evpn", entry_a(**first)))
    wait_for(r3_route_is(r3, RD_A, KEY_A, want(10, "10.71.1.1", MAC)), "the entry")

    commit(r1, family("l2vpn-evpn", entry_a(label=20)))
    wait_for(r3_route_is(r3, RD_A, KEY_A, want(20, "10.71.1.1", MAC)), "label 20 at r3")

    commit(r1, family("l2vpn-evpn", entry_a(**{"gateway-ip": "10.71.1.2"})))
    wait_for(r3_route_is(r3, RD_A, KEY_A, want(20, "10.71.1.2", MAC)), "gateway at r3")

    commit(r1, family("l2vpn-evpn", entry_a(**{"router-mac": MAC2})))
    wait_for(r3_route_is(r3, RD_A, KEY_A, want(20, "10.71.1.2", MAC2)), "MAC at r3")

    # the other case of the choice replaces the gateway IP, in one commit
    edits_ok(
        r1,
        [
            ("remove", BGP + "/address-family/" + PATH_A + "/gateway-ip", None),
            ("merge", BGP, {MODULE: family("l2vpn-evpn", entry_a(esi=ESI))}),
        ],
    )
    wait_for(r3_route_is(r3, RD_A, KEY_A, want(20, None, MAC2)), "no gateway at r3")
    wait_for(r1_esi_is(r1, RD_A, KEY_A, ESI), "the ESI at r1")

    remove(r1, PATH_A + "/router-mac")
    wait_for(r3_route_is(r3, RD_A, KEY_A, want(20)), "no router MAC at r3")

    remove(r1, PATH_A + "/esi")
    wait_for(r1_esi_is(r1, RD_A, KEY_A, None), "no ESI at r1")
    wait_for(r3_route_is(r3, RD_A, KEY_A, want(20)), "the entry with its label alone")


def test_the_next_hop_follows_the_session(tgen):
    "r1's address on each session, in the family of the session."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2, r3 = tgen.gears["r2"], tgen.gears["r3"]
    wait_for(next_hop_is(r3, RD_A, KEY_A, R1), "r1's IPv4 address at r3")
    wait_for(next_hop_is(r2, RD_A, KEY_A, R1_V6), "r1's IPv6 address at r2")


def test_entries_of_each_rd_and_one_removed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    networks = {
        "network": {
            "rd-ipv4": [
                {
                    "administrator": "192.0.2.1",
                    "assigned-number": 3,
                    "ethernet-tag": 5,
                    "prefix": PREFIX_B,
                    "label": 30,
                    "gateway-ip": "2001:db8:71::1",
                }
            ],
            "rd-as4": [
                {
                    "administrator": 70000,
                    "assigned-number": 2,
                    "ethernet-tag": 0,
                    "prefix": PREFIX_C,
                    "label": 40,
                    "router-mac": MAC,
                }
            ],
        }
    }
    commit(r1, family("l2vpn-evpn", networks))
    wait_for(r3_route_is(r3, RD_B, KEY_B, want(30, "2001:db8:71::1")), "the IPv6 entry")
    wait_for(r3_route_is(r3, RD_C, KEY_C, want(40, None, MAC)), "the rd-as4 entry")

    remove(r1, PATH_C)
    wait_for(r3_route_is(r3, RD_C, KEY_C, None), "the rd-as4 entry gone")
    wait_for(r3_route_is(r3, RD_A, KEY_A, want(20)), "the entry of RD_A stays")
    wait_for(r3_route_is(r3, RD_B, KEY_B, want(30, "2001:db8:71::1")), "RD_B stays")


def test_a_restart_keeps_the_entries(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    commit(r1, family("l2vpn-evpn", entry_a(**{"router-mac": MAC})))
    wait_for(r3_route_is(r3, RD_A, KEY_A, want(20, None, MAC)), "the MAC")

    restart_bgpd(r1)
    wait_for(established(r3, R1), "r3 never reached r1 after the restart")
    wait_for(r3_route_is(r3, RD_A, KEY_A, want(20, None, MAC)), "RD_A restarted")
    wait_for(r3_route_is(r3, RD_B, KEY_B, want(30, "2001:db8:71::1")), "RD_B restarted")
    wait_for(r3_route_is(r3, RD_C, KEY_C, None), "no rd-as4 entry after the restart")


def test_the_container_removed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    remove(r1, "l2vpn-evpn/network")
    wait_for(r3_route_is(r3, RD_A, KEY_A, None), "RD_A gone")
    wait_for(r3_route_is(r3, RD_B, KEY_B, None), "RD_B gone")
