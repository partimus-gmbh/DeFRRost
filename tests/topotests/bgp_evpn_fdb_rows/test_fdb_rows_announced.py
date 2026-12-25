#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What leaf1 announces of a MAC on the segment es1 that a peer has there too.

The peer is ExaBGP in the namespace of leaf3, on the segment by its routes, or
leaf2. leaf3 is on no segment: it has the routes of leaf1 and of leaf2, not
those of ExaBGP, which speaks to leaf1 alone.
"""

import os
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from fdb_rows_cases import (  # noqa: E402, F401
    leaves,
    test_the_configuration_loads,
)
from fdb_rows_common import (  # noqa: E402
    ESI,
    LO,
    expect,
    forget,
    is_behind,
    is_here,
    run,
    speak,
    start,
    stays,
    write_static,
)
from test_fdb_rows_peer import (  # noqa: E402, F401
    EXABGP6,
    VTEP,
    mac_route,
    peer,
    segment_routes,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LEAF1_SESSION = "192.168.1.1"


@pytest.fixture(scope="module")
def tgen(request):
    "The topology with a VXLAN device for each VNI, and ExaBGP beside leaf3."
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not os.path.exists(EXABGP6):
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = start(request.module, "own")
    run(tgen.gears["leaf3"], "ip addr add %s/24 dev leaf3-eth0" % VTEP)
    tgen.mode = "own"
    yield tgen
    tgen.stop_topology()


def announcers(leaf3, mac):
    "The VTEPs whose routes of mac leaf3 has, by the names of the leaves."
    out = leaf3.vtysh_cmd("show bgp l2vpn evpn route type macip json", isjson=True)
    names = {address: name for name, address in LO.items()}
    found = set()

    def walk(value, prefix):
        if isinstance(value, dict):
            if mac in prefix:
                for hop in value.get("nexthops", []):
                    found.add(names.get(hop.get("ip"), hop.get("ip")))
            for key, below in value.items():
                walk(below, key if key.startswith("[2]") else prefix)
        elif isinstance(value, list):
            for below in value:
                walk(below, prefix)

    walk(out, "")
    return found


def announced_by(leaf3, mac, name):
    "A check: leaf3 has the route of mac from the leaf."

    def check():
        found = announcers(leaf3, mac)
        return None if name in found else "%s is announced by %s" % (mac, found)

    return check


def announced_by_nobody(leaf3, mac):
    "A check: leaf3 has no route of mac."

    def check():
        found = announcers(leaf3, mac)
        return "%s is announced by %s" % (mac, found) if found else None

    return check


def is_beaten(leaf1, mac):
    "A check: leaf1's bgpd has its own path of mac, and a peer's one is the best."

    def check():
        out = leaf1.vtysh_cmd(
            "show bgp l2vpn evpn route vni 100 mac %s json" % mac, isjson=True
        )
        paths = [
            path
            for some in (out or {}).get("paths", [])
            for path in (some if isinstance(some, list) else [some])
        ]
        own = [path for path in paths if path.get("local")]
        best = [path for path in paths if path.get("bestpath", {}).get("overall")]
        if own and best and own[0] not in best:
            return None
        return "bgpd has %d own paths, best %s" % (len(own), best)

    return check


def updates_from_leaf1(leaf3):
    "The number of UPDATEs leaf3 has had from leaf1."
    out = leaf3.vtysh_cmd("show bgp neighbors %s json" % LEAF1_SESSION, isjson=True)
    return out[LEAF1_SESSION]["messageStats"]["updatesRecv"]


def words_of_zebra(leaf):
    "How often zebra has told bgpd that a MAC or an address comes or goes."
    out = leaf.vtysh_cmd("show zebra client json", isjson=True)
    counts = [
        client["evpn"]["macIp"]
        for client in out["bgp"]
        if "macIp" in client.get("evpn", {})
    ]
    assert counts, "no session of bgpd: %s" % out
    return sum(count["add"] + count["delete"] for count in counts)


def routes_told_to_zebra(leaf):
    "How often bgpd has told zebra of a peer's MAC or address."
    out = leaf.vtysh_cmd("show zebra client json", isjson=True)
    counts = [
        client["evpn"]["remoteMacIp"]["add"]
        for client in out["bgp"]
        if "remoteMacIp" in client.get("evpn", {})
    ]
    assert counts, "no session of bgpd: %s" % out
    return sum(counts)


def host_on_the_segment(leaves, mac):
    "A host with mac speaks on es1 at leaf1, which announces it."
    leaf1, _, leaf3 = leaves

    def heard():
        speak(leaf1, mac, port="es1")
        return is_here(leaf1, mac, 100, intf="es1")()

    expect(heard, "%s on es1 of leaf1" % mac)
    expect(announced_by(leaf3, mac, "leaf1"), "leaf1's route of its host")


def test_a_peers_static_route_comes_and_goes(leaves, peer):
    """A static route of the segment's peer beats the host of leaf1. When it
    goes, leaf1 announces its host again, which has not moved."""
    leaf1, _, leaf3 = leaves
    mac = "00:00:5e:00:53:61"
    peer.says(*segment_routes("es1"))
    host_on_the_segment(leaves, mac)
    peer.says(*segment_routes("es1"), mac_route(mac, esi=ESI["es1"], static=True))
    # leaf2 had it from leaf1 alone, and ends its own route behind the hold
    expect(announced_by_nobody(leaf3, mac), "the static route beats the host")
    expect(is_here(leaf1, mac, 100, intf="es1"), "the host is at leaf1 still")
    peer.says(*segment_routes("es1"))
    expect(announced_by(leaf3, mac, "leaf1"), "the host is announced again")
    expect(is_here(leaf1, mac, 100, intf="es1"), "the host is at leaf1")


def test_an_operator_writes_a_static_row_and_takes_it_back(leaves, peer):
    """The same with leaf2, whose operator writes the MAC on the segment's port."""
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:62"
    peer.says()
    host_on_the_segment(leaves, mac)
    expect(is_here(leaf2, mac, 100, intf="es1"), "leaf2 has leaf1's host")
    write_static(leaf2, mac, port="es1")
    expect(
        lambda: "leaf1 announces it"
        if "leaf1" in announcers(leaf3, mac)
        else announced_by(leaf3, mac, "leaf2")(),
        "the static row of leaf2 beats the host",
    )
    forget(leaf2, mac, port="es1")
    expect(announced_by(leaf3, mac, "leaf1"), "the host is announced again")
    expect(is_here(leaf1, mac, 100, intf="es1"), "the host is at leaf1")
    # leaf2 can announce it too now, for leaf1
    proxies = {"localInactive": True, "peerActive": True, "stickyMac": None}
    expect(is_here(leaf2, mac, 100, **proxies), "leaf2 has leaf1's host")


def test_two_leaves_of_a_segment_hear_a_host(leaves, peer):
    """A host on the segment of leaf1 and leaf2 is heard by both. zebra of each
    knows that the other one has it too, also behind each word of its own: the
    host goes from one leaf and is heard there again."""
    leaf1, leaf2, leaf3 = leaves
    mac = "00:00:5e:00:53:67"
    both = {"intf": "es1", "peerActive": True, "localInactive": None}
    peer.says()
    host_on_the_segment(leaves, mac)
    expect(is_here(leaf2, mac, 100, intf="es1"), "leaf2 has leaf1's host")

    def heard():
        speak(leaf2, mac, port="es1")
        return is_here(leaf2, mac, 100, **both)()

    expect(heard, "leaf2 hears the host, leaf1 has it too")
    expect(is_here(leaf1, mac, 100, **both), "leaf1 has the host, leaf2 too")
    for leaf in (leaf1, leaf2):
        stays(is_here(leaf, mac, 100, **both), "%s with both" % leaf.name)
        expect(announced_by(leaf3, mac, leaf.name), "the route of %s" % leaf.name)
    forget(leaf2, mac, port="es1")
    proxies = {"localInactive": True, "peerActive": True}
    expect(is_here(leaf2, mac, 100, **proxies), "leaf2 has leaf1's host alone")
    stays(is_here(leaf2, mac, 100, **proxies), "leaf2 with leaf1's host")
    expect(heard, "leaf2 hears the host again")
    stays(is_here(leaf2, mac, 100, **both), "leaf2 with both again")


def test_a_route_that_takes_a_host_is_told_once(leaves, peer):
    """Hosts of leaf1 move to a peer. bgpd tells zebra each route once: zebra
    takes its host back because of that route, and has it."""
    leaf1, _, leaf3 = leaves
    macs = ["02:00:5e:00:54:%02x" % i for i in range(50)]
    peer.says(*segment_routes("es1"))

    def all_say(check, *args):
        return next((answer for mac in macs if (answer := check(mac, *args)())), None)

    def heard():
        speak(leaf1, *macs)
        return all_say(lambda mac: is_here(leaf1, mac, 100, intf="p1"))

    expect(heard, "the hosts on p1 of leaf1")
    expect(
        lambda: all_say(lambda mac: announced_by(leaf3, mac, "leaf1")),
        "leaf1's routes of its hosts",
    )
    before = routes_told_to_zebra(leaf1)
    peer.says(*segment_routes("es1"), *[mac_route(mac, seq=5) for mac in macs])
    expect(
        lambda: all_say(lambda mac: is_behind(leaf1, mac, 100, remoteVtep=VTEP)),
        "the hosts behind the peer",
    )
    expect(
        lambda: all_say(lambda mac: announced_by_nobody(leaf3, mac)),
        "leaf1 has taken its routes back",
    )

    def told_once():
        told = routes_told_to_zebra(leaf1) - before
        return None if told == len(macs) else "%d routes for %d" % (told, len(macs))

    stays(told_once, "each route told once")


def test_a_peer_keeps_a_lower_number(leaves, peer):
    """A peer of the segment has the host and says so with a lower number than
    before. leaf1 goes on with its route for the peer: over a minute zebra and
    leaf1 say nothing but the one change there may be, and the route is there."""
    leaf1, _, leaf3 = leaves
    mac = "00:00:5e:00:53:63"
    esi = ESI["es1"]
    peer.says(*segment_routes("es1"), mac_route(mac, esi=esi, seq=1))
    expect(announced_by(leaf3, mac, "leaf1"), "leaf1's route for the peer")
    updates, words = updates_from_leaf1(leaf3), words_of_zebra(leaf1)
    peer.says(*segment_routes("es1"), mac_route(mac, esi=esi, seq=0))
    missing = []

    def look():
        missing.append("leaf1" not in announcers(leaf3, mac))

    stays(look, "the looks at leaf3", 60)
    updates = updates_from_leaf1(leaf3) - updates
    words = words_of_zebra(leaf1) - words
    assert words <= 2 and updates <= 2 and not any(missing), (
        "in a minute zebra told bgpd %d times of a host, leaf1 sent %d UPDATEs, "
        "its route was missing at %d of %d looks"
        % (words, updates, sum(missing), len(missing))
    )


def test_the_hold_ends_the_route_for_a_peer(leaves, peer):
    """The peer's host goes and nobody else has heard it: leaf1's route for the
    peer goes behind the hold of 2 s."""
    leaf3 = leaves[2]
    mac = "00:00:5e:00:53:64"
    peer.says(*segment_routes("es1"), mac_route(mac, esi=ESI["es1"]))
    expect(announced_by(leaf3, mac, "leaf1"), "leaf1's route for the peer")
    peer.says(*segment_routes("es1"))
    expect(announced_by_nobody(leaf3, mac), "the route ends")
    stays(announced_by_nobody(leaf3, mac), "no route")


@pytest.mark.parametrize("daemon", ["bgpd", "zebra"])
def test_a_host_that_is_beaten_when_a_daemon_starts_again(leaves, peer, tgen, daemon):
    """A peer's static route beats the host of leaf1, and a daemon of leaf1
    starts again. The host stays unannounced, and is announced behind the end of
    that route."""
    leaf1, _, leaf3 = leaves
    mac = {"bgpd": "00:00:5e:00:53:65", "zebra": "00:00:5e:00:53:66"}[daemon]
    static = mac_route(mac, esi=ESI["es1"], static=True)
    peer.says(*segment_routes("es1"))
    host_on_the_segment(leaves, mac)
    peer.says(*segment_routes("es1"), static)
    expect(announced_by_nobody(leaf3, mac), "the static route beats the host")
    expect(is_beaten(leaf1, mac), "leaf1 has both paths")
    kill_router_daemons(tgen, "leaf1", [daemon], save_config=False)
    start_router_daemons(tgen, "leaf1", [daemon])
    expect(is_beaten(leaf1, mac), "leaf1 has the peer's route again", 120)
    stays(announced_by_nobody(leaf3, mac), "the host unannounced", 10)
    peer.says(*segment_routes("es1"))
    expect(announced_by(leaf3, mac, "leaf1"), "the host is announced again")
    expect(is_here(leaf1, mac, 100, intf="es1"), "the host is at leaf1")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
