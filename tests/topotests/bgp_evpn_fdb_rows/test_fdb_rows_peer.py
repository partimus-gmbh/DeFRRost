#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The VXLAN device's rows for routes that no leaf sends.

ExaBGP in the namespace of leaf3 is a peer of leaf1 alone and says what a test
gives it: a gateway's MAC, one that moves too often, a neighbor of a segment
without its MAC, a MAC no host has. Its VTEP is the address it speaks from.
Each test runs with leaf1 in both modes and asks for the device's row alone.
"""

import json
import os
import signal
import subprocess
import sys

import pytest
from lib import exabgp6_peer, topotest
from lib.evpn_segment import no_segment_ok, segment_path
from lib.in_memory import InMemory
from lib.mgmt_edit import datastore, edit_ok, edits_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from fdb_rows_cases import (  # noqa: E402, F401
    leaves,
    segment,
    test_the_configuration_loads,
)
from fdb_rows_common import (  # noqa: E402
    ESI,
    LO,
    carrier,
    expect,
    fdb,
    forget,
    is_behind,
    is_here,
    rows,
    run,
    speak,
    start,
    stays,
    zebra_mac,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

EXABGP6 = "/opt/exabgp6/bin/python"
LAUNCHER = os.path.join(CWD, "../lib/exabgp6_evpn.py")
VTEP = "192.168.1.9"
LEAF1 = "192.168.1.1"
SERVICES = "/frr-services:services"
DAD = SERVICES + '/domain[name="dc"]/evpn/duplicate-address-detection'
GATEWAYS = SERVICES + "/evpn/default-gateway-community/receive"

CONF = """neighbor %s {
	router-id %s;
	local-address %s;
	local-as 65000;
	peer-as 65000;
	hold-time %d;
	family {
		l2vpn evpn;
	}
}
""" % (
    LEAF1,
    VTEP,
    VTEP,
    exabgp6_peer.HOLD,
)
ENV = [
    "exabgp_daemon_user=root",
    "exabgp_daemon_drop=false",
    "exabgp_api_cli=false",
    "exabgp_tcp_bind=",
]


@pytest.fixture(scope="module", params=["own", "svd"])
def tgen(request):
    "The topology with leaf1 in the mode, and ExaBGP beside leaf3."
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not os.path.exists(EXABGP6):
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = start(request.module, request.param)
    run(tgen.gears["leaf3"], "ip addr add %s/24 dev leaf3-eth0" % VTEP)
    tgen.mode = request.param
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def device(tgen):
    "leaf1's VXLAN device of the VNI 100."
    return "vxlan0" if tgen.mode == "svd" else "vxlan100"


def mac_route(mac, ip=None, **more):
    "The route of a MAC in the VNI 100, or of one with its address."
    route = {
        "rd": VTEP + ":100",
        "mac": mac,
        "vni": 100,
        "rt": "65000:100",
        "nexthop": VTEP,
        "static": False,
        "seq": 0,
        "default_gateway": False,
    }
    if ip:
        route["ip"] = ip
    route.update(more)
    return route


def segment_routes(name):
    "The routes of a VTEP that is on the segment."
    esi = ESI[name]
    return [
        {
            "type": 4,
            "rd": VTEP + ":5",
            "esi": esi,
            "ip": VTEP,
            "es_import": esi[3:20],
            "nexthop": VTEP,
        },
        {
            "type": 1,
            "rd": VTEP + ":5",
            "esi": esi,
            "etag": 4294967295,
            "vni": 0,
            "rt": "65000:100",
            "nexthop": VTEP,
        },
        {
            "type": 1,
            "rd": VTEP + ":100",
            "esi": esi,
            "etag": 0,
            "vni": 100,
            "rt": "65000:100",
            "nexthop": VTEP,
        },
    ]


class Peer:
    "ExaBGP and the routes it has announced."

    def __init__(self, tgen):
        self.leaf1 = tgen.gears["leaf1"]
        # a write that the disk holds up would hold up ExaBGP
        self.files = InMemory(tgen.logdir, ["exabgp6.log"])
        self.path = self.files.path("routes-%s.json" % tgen.mode)
        conf = self.files.path("exabgp6.conf")
        with open(conf, "w") as f:
            f.write(CONF)
        self._write([])
        edit_ok(
            self.leaf1,
            "merge",
            '/frr-vrf:vrf[name="default"]',
            {
                "frr-vrf:vrf": [
                    {
                        "name": "default",
                        "frr-bgp:bgp": {
                            "neighbor": [
                                {
                                    "address": VTEP,
                                    "remote-as": 65000,
                                    "transport": {"passive-mode": True},
                                    "timers": {
                                        "keepalive": exabgp6_peer.KEEPALIVE,
                                        "holdtime": exabgp6_peer.HOLD,
                                    },
                                }
                            ]
                        },
                    }
                ]
            },
        )
        self.log = open(self.files.path("exabgp6.log"), "a")
        self.proc = tgen.gears["leaf3"].popen(
            ["env"] + ENV + [EXABGP6, LAUNCHER, conf, self.path],
            stdout=self.log,
            stderr=self.log,
        )
        expect(self._is_up, "the session of ExaBGP", 60)

    def _write(self, routes):
        text = json.dumps(routes)
        with open(self.path, "w") as f:
            f.write(text)
        return text

    def _state(self):
        out = self.leaf1.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
        return out.get("peers", {}).get(VTEP, {})

    def _is_up(self):
        state = self._state().get("state")
        return None if state == "Established" else state or "no session"

    def says(self, *routes):
        "These routes and no others from now on. leaf1's bgpd has read them."
        loaded = self.path + ".loaded"
        if os.path.exists(loaded):
            os.unlink(loaded)
        text = self._write(list(routes))
        self.proc.send_signal(signal.SIGUSR1)

        def taken():
            if not os.path.exists(loaded):
                return "ExaBGP has not read the routes"
            with open(loaded) as f:
                return None if f.read() == text else "ExaBGP has other routes"

        expect(taken, "ExaBGP takes the routes")

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.log.close()
        self.files.keep()


@pytest.fixture(scope="module")
def peer(tgen):
    peer = Peer(tgen)
    yield peer
    peer.stop()


def device_has(leaf1, mac, device, *wanted):
    "A check: the VXLAN device's rows of mac are these."

    def check():
        got = rows(leaf1, mac, 100, device)["device"]
        if got == list(wanted):
            return None
        return "the device has %s, wanted %s, zebra has %s" % (
            got,
            list(wanted),
            json.dumps(zebra_mac(leaf1, mac, 100)),
        )

    return check


def dynamic(device, target=VTEP):
    "The device's row of a MAC that may move."
    return "%s %s extern_learn" % (device, target)


def static(device, target=VTEP):
    "The device's row of a MAC that may not move."
    return "%s %s static sticky" % (device, target)


def soon(check, what, limit=10):
    "The check is content within limit seconds by the clock."
    topotest.expect_within(check, None, limit, what)


@pytest.mark.parametrize("ip", [None, "10.1.0.41"], ids=["mac", "mac and address"])
def test_a_gateways_mac_becomes_static(leaves, device, peer, ip):
    """The policy that takes a gateway's MAC for static is set and goes away. The
    community is on the MAC's route, or on the one with its address alone."""
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:41" if ip else "00:00:5e:00:53:40"
    peer.says(mac_route(mac, ip))
    soon(device_has(leaf1, mac, device, dynamic(device)), "the row of the host", 60)
    peer.says(mac_route(mac, ip, default_gateway=True))
    soon(is_behind(leaf1, mac, 100, remoteGatewayMac=True), "the gateway's MAC", 60)
    try:
        edit_ok(
            leaf1,
            "merge",
            SERVICES,
            {
                "frr-services:services": {
                    "evpn": {"default-gateway-community": {"receive": "as-static"}}
                }
            },
        )
        soon(device_has(leaf1, mac, device, static(device)), "a static row")
    finally:
        edit_ok(leaf1, "remove", GATEWAYS)
    soon(device_has(leaf1, mac, device, dynamic(device)), "a row that may move")
    peer.says()
    soon(device_has(leaf1, mac, device), "no row", 60)


def detection(leaf, freeze, moves=2):
    "So many moves in 180 s make a duplicate. It is held still, or only marked."
    edits = []
    if not freeze:
        edits.append(("remove", DAD + "/freeze", None))
    values = {"detect": "enable", "max-moves": moves, "detection-time": 180}
    if freeze:
        values["freeze"] = "permanent"
    edits.append(
        (
            "merge",
            SERVICES,
            {
                "frr-services:services": {
                    "domain": [
                        {
                            "name": "dc",
                            "evpn": {"duplicate-address-detection": values},
                        }
                    ]
                }
            },
        )
    )
    edits_ok(leaf, edits)


def test_a_frozen_duplicate_has_no_row(leaves, device, peer):
    """A MAC moves between leaf1's port and the VTEP until it is a duplicate.
    While duplicates are held still it has no row, and one when they are not,
    or when an operator clears it."""
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:43"
    # zebra detects none on a node with a segment
    own = datastore(leaf1, "running", segment_path("es1"))
    no_segment_ok(leaf1, "es1")
    detection(leaf1, True)
    try:
        peer.says(mac_route(mac))
        soon(device_has(leaf1, mac, device, dynamic(device)), "the first row", 60)
        for seq in range(2, 12, 2):
            if zebra_mac(leaf1, mac, 100).get("isDuplicate"):
                break
            speak(leaf1, mac)
            soon(is_here(leaf1, mac, 100, intf="p1"), "%s on p1" % mac, 60)
            peer.says(mac_route(mac, seq=seq))
            soon(is_behind(leaf1, mac, 100), "%s behind the VTEP" % mac, 60)
        assert zebra_mac(leaf1, mac, 100).get("isDuplicate"), "no duplicate"
        soon(device_has(leaf1, mac, device), "the frozen MAC has no row")
        detection(leaf1, False)
        soon(device_has(leaf1, mac, device, dynamic(device)), "the row is back")
        detection(leaf1, True)
        soon(device_has(leaf1, mac, device), "the frozen MAC has no row again")
        run(leaf1, "vtysh -c 'clear evpn dup-addr vni 100 mac %s'" % mac)
        soon(
            device_has(leaf1, mac, device, dynamic(device)), "the row of a cleared MAC"
        )
    finally:
        edit_ok(leaf1, "remove", DAD)
        edit_ok(leaf1, "replace", segment_path("es1"), own)
    peer.says()
    soon(device_has(leaf1, mac, device), "no row", 60)


def test_a_frozen_host_goes_and_the_route_has_the_mac(leaves, device, peer):
    """bgpd is not told of a host that is held as a duplicate, so its best route
    stays the peer's. When the host's row goes, the MAC is behind the VTEP in
    the same moment, as long as the peer says it. A route that the peer took
    back meanwhile is not put in force."""
    leaf1 = leaves[0]
    # zebra detects none on a node with a segment
    own = datastore(leaf1, "running", segment_path("es1"))
    no_segment_ok(leaf1, "es1")
    # the third one, to the port, makes the duplicate
    detection(leaf1, True, moves=3)
    try:
        for mac, there in (("00:00:5e:00:53:47", True), ("00:00:5e:00:53:48", False)):
            peer.says(mac_route(mac))
            soon(device_has(leaf1, mac, device, dynamic(device)), "the first row", 60)
            speak(leaf1, mac)
            soon(is_here(leaf1, mac, 100, intf="p1"), "%s on p1" % mac, 60)
            peer.says(mac_route(mac, seq=2))
            soon(is_behind(leaf1, mac, 100), "%s behind the VTEP" % mac, 60)
            speak(leaf1, mac)
            soon(is_here(leaf1, mac, 100, intf="p1"), "%s on p1 again" % mac, 60)
            shown = zebra_mac(leaf1, mac, 100)
            assert shown.get("isDuplicate"), "no duplicate"
            route = shown.get("bgpRoute", {})
            assert (route.get("vtep"), route.get("reason")) == (VTEP, "host"), shown
            if not there:
                peer.says()
            forget(leaf1, mac)
            if there:
                soon(is_behind(leaf1, mac, 100), "%s is the peer's" % mac)
                assert zebra_mac(leaf1, mac, 100)["bgpRoute"]["inForce"], mac
                soon(device_has(leaf1, mac, device, dynamic(device)), "its row")
            else:
                soon(lambda m=mac: zebra_mac(leaf1, m, 100) or None, "no entry")
                stays(device_has(leaf1, mac, device), "no row")
    finally:
        edit_ok(leaf1, "remove", DAD)
        edit_ok(leaf1, "replace", segment_path("es1"), own)
        peer.says()


def test_a_route_with_a_flood_address(leaves, device, peer):
    """Routes for the address zero and for a group address come and go. The
    rows for flooded frames stay, and no other one is there."""
    leaf1 = leaves[0]
    macs = ("00:00:00:00:00:00", "01:00:5e:00:00:05")

    def flooded():
        return sorted(
            (row["mac"], row.get("dst", ""), row.get("src_vni", 0))
            for row in fdb(leaf1)
            if row["ifname"] == device and row["mac"] in macs
        )

    def all_leaves():
        have = {row[1] for row in flooded()}
        return None if {LO["leaf2"], LO["leaf3"]} <= have else "to %s" % have

    expect(all_leaves, "the rows for flooded frames")
    before = flooded()

    def same():
        now = flooded()
        return None if now == before else "%s, was %s" % (now, before)

    markers = ("00:00:5e:00:53:44", "00:00:5e:00:53:45")
    peer.says(mac_route(markers[0]), *[mac_route(mac) for mac in macs])
    soon(is_behind(leaf1, markers[0], 100), "the route beside them", 60)
    stays(same, "the rows for flooded frames", 3)
    peer.says(mac_route(markers[1]))
    soon(is_behind(leaf1, markers[1], 100), "the route behind the withdrawal", 60)
    stays(same, "the rows for flooded frames", 3)
    peer.says()


@pytest.fixture
def down_segment(leaves, peer):
    "es1 is down at leaf1 and at leaf2. The VTEP is on it."
    leaf1, leaf2, _ = leaves
    carrier(leaf2, "es1", False)
    carrier(leaf1, "es1", False)
    peer.says(*segment_routes("es1"))

    def check():
        entry = segment(leaf1, "es1")
        if "operUp" in entry.get("flags", []):
            return "es1 is up"
        vteps = [v.get("vtep") for v in entry.get("vteps", [])]
        active = "nexthopGroupActive" in entry.get("flags", [])
        return None if active and vteps == [VTEP] else json.dumps(entry)

    try:
        expect(check, "es1 is down and has the VTEP alone")
        yield "es1"
    finally:
        peer.says()
        carrier(leaf1, "es1", True)
        carrier(leaf2, "es1", True)


def test_a_peers_neighbor_makes_a_mac_static(leaves, device, peer, down_segment):
    """A MAC of the segment that is down goes by the network while a peer has
    it, also if the peer names it with a neighbor's address only."""
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:46"
    neighbor = mac_route(mac, "10.1.0.46", esi=ESI[down_segment])
    for _ in range(2):
        peer.says(*segment_routes(down_segment), neighbor)
        soon(
            device_has(leaf1, mac, device, dynamic(device, "group")),
            "the row to the segment",
            30,
        )
        peer.says(*segment_routes(down_segment))
        # the neighbor is held for 2 s
        soon(device_has(leaf1, mac, device), "no row", 30)


def test_a_down_segments_group_ends(leaves, device, peer, down_segment):
    """The segment's last VTEP leaves it and comes back while its MAC stays."""
    leaf1 = leaves[0]
    mac = "00:00:5e:00:53:47"
    route = mac_route(mac, esi=ESI[down_segment])
    wanted = dynamic(device, "group")
    peer.says(*segment_routes(down_segment), route)
    soon(device_has(leaf1, mac, device, wanted), "the row to the segment", 30)
    peer.says(route)
    soon(device_has(leaf1, mac, device), "no row without a group", 30)
    peer.says(*segment_routes(down_segment), route)
    soon(device_has(leaf1, mac, device, wanted), "the row to the segment again", 30)
