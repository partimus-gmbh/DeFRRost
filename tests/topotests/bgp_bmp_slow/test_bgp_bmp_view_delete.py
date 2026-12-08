#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# What a BMP collector gets of an imported view that is deleted while it has
# an established neighbor and a router ID from zebra that waits for that
# neighbor to go.
#
#   +------+         +------+         +------+
#   | bmp1 | --s1--- |  R1  | --s1--- |  R2  |
#   +------+         +------+         +------+
#
# R1 (-M bmp) has the default instance with a router ID of its own, and the
# views viewn and viewz with zebra's router ID. viewn has the neighbor R2.
# The target of the default instance imports viewn, its session goes to bmp1.
#
# - R2 resets the session with a NOTIFICATION before the collector connects:
#   the neighbor's last reset is one R2 made.
# - zebra's router ID changes while viewn's neighbor is up: viewz takes it,
#   viewn keeps the one it runs with until its last established neighbor
#   goes.
# - viewn is deleted. Its neighbor goes down with it, and viewn's router ID
#   would change then. The collector gets the Peer Down of the neighbor and
#   then the Peer Down of viewn's Loc-RIB, under the router ID of its Peer
#   Up, and nothing of viewn after that: the last Loc-RIB notification of
#   viewn is a Peer Down. The neighbor's Peer Down reports the deletion
#   (RFC 7854 section 4.9, reason 5: monitoring ends for configuration
#   reasons), not its last reset, with the time of the deletion.

import json
import os
import sys
import time
from datetime import datetime

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../lib/"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]

BMP_IP = "192.0.2.10"
BMP_PORT = 1789
R2_IP = "192.0.2.2"
VIEWN_AS = 65010
OLD_ID = "10.255.0.1"
NEW_ID = "10.255.0.9"
LOCRIB = "loc-rib instance"
REMOTE_RESET = "BGP Notification received"
# RFC 7854 section 4.9
BMP_PEERDOWN_ENDMONITOR = 5
# the neighbor's session is older than this when viewn is deleted
MIN_UPTIME_MS = 5000


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_bmp_server("bmp1", ip=BMP_IP, defaultRoute="via 192.0.2.1", port=BMP_PORT)

    s1 = tgen.add_switch("s1")
    s1.add_link(tgen.gears["r1"])
    s1.add_link(tgen.gears["r2"])
    s1.add_link(tgen.gears["bmp1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "view_delete/r1/frr.conf"),
        [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "view_delete/r2/frr.conf"),
        [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, None)],
    )
    tgen.start_router()

    tgen.gears["bmp1"].start(log_file=_log_file(tgen))


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.gears["bmp1"].stop()
    tgen.stop_topology()


def _log_file(tgen):
    return os.path.join(tgen.logdir, "bmp1", "bmp.log")


def _messages(tgen, after=-1):
    "What bmp1 logged after seq after, in the order it received it."
    out = tgen.gears["bmp1"].run("cat {} 2>/dev/null".format(_log_file(tgen)))
    msgs = []
    for line in out.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("seq", -1) > after:
            msgs.append(msg)
    return sorted(msgs, key=lambda m: m.get("seq", -1))


def _viewn_locrib(msg):
    return msg.get("peer_type") == LOCRIB and msg.get("peer_asn") == VIEWN_AS


def _viewn_neighbor(msg):
    return msg.get("peer_ip") == R2_IP


def _vtysh_json(router, command):
    try:
        return json.loads(router.vtysh_cmd(command))
    except ValueError:
        return {}


def _configure(router, lines):
    router.vtysh_cmd("\n".join(["configure terminal"] + lines + ["end"]) + "\n")


def _router_id(router, view):
    "The router ID view runs with, None while bgpd does not tell it."
    return _vtysh_json(router, "show bgp view {} ipv4 unicast json".format(view)).get(
        "routerId"
    )


def _neighbor(router):
    "r1's view of viewn's neighbor, None unless bgpd answered with it."
    out = router.vtysh_json("show bgp view viewn neighbors {} json".format(R2_IP))
    return out.get(R2_IP) if out is not None else None


def _peer_down_time(msg):
    "The timestamp of a Peer Down as seconds since the epoch."
    return datetime.fromisoformat(msg["timestamp"]).timestamp()


def _neighbor_state(router):
    peers = (
        _vtysh_json(router, "show bgp view viewn summary json")
        .get("ipv4Unicast", {})
        .get("peers", {})
    )
    return peers.get(R2_IP, {}).get("state")


def _running_config(router):
    "bgpd's running configuration, None unless bgpd answered with one."
    out = router.vtysh_cmd("show running-config bgpd")
    return out if "router bgp 65001" in out else None


def _mark(tgen, router, prefix):
    """Adds a route of the default instance and returns its seq at bmp1.
    What the session sent before the route was added has a lower seq."""
    _configure(
        router,
        [
            "router bgp 65001",
            " address-family ipv4 unicast",
            "  network " + prefix,
            " exit-address-family",
            "exit",
        ],
    )
    found = []

    def logged():
        for m in _messages(tgen):
            if (
                m.get("bmp_log_type") == "update"
                and m.get("policy") == "loc-rib"
                and m.get("ip_prefix") == prefix
            ):
                found.append(m["seq"])
                return True
        return False

    _, ok = topotest.run_and_expect(logged, True, count=60, wait=1)
    assert ok, "the marker route %s did not reach bmp1" % prefix
    return found[-1]


def test_session_up():
    """viewn's neighbor is up, the session to bmp1 imports viewn: bmp1 has the
    Peer Up of viewn's Loc-RIB under the router ID zebra gave and the Peer Up
    of the neighbor."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    _, state = topotest.run_and_expect(
        lambda: _neighbor_state(r1), "Established", count=60, wait=1
    )
    assert state == "Established", "viewn's neighbor is %s" % state

    # R2 resets the session: r1's last reset of the neighbor is R2's
    tgen.gears["r2"].vtysh_cmd("clear bgp {}".format("192.0.2.1"))

    def reset_by_r2():
        n = _neighbor(r1)
        if n is None:
            return None
        return {"state": n.get("bgpState"), "reset": n.get("lastResetDueTo")}

    want = {"state": "Established", "reset": REMOTE_RESET}
    _, got = topotest.run_and_expect(reset_by_r2, want, count=60, wait=1)
    assert got == want, "viewn's neighbor after R2's reset: %s" % got

    assert _router_id(r1, "viewn") == OLD_ID, "viewn does not run with %s" % OLD_ID

    _configure(
        r1,
        [
            "router bgp 65001",
            " bmp targets t",
            "  bmp monitor ipv4 unicast loc-rib",
            "  bmp import-vrf-view viewn",
            "  bmp connect {} port {} min-retry 1000 max-retry 10000".format(
                BMP_IP, BMP_PORT
            ),
            " exit",
            "exit",
        ],
    )

    def ups():
        msgs = [m for m in _messages(tgen) if m.get("bmp_log_type") == "peer up"]
        return {
            "loc-rib": any(
                _viewn_locrib(m) and m.get("peer_bgp_id") == OLD_ID for m in msgs
            ),
            "neighbor": any(_viewn_neighbor(m) for m in msgs),
        }

    want = {"loc-rib": True, "neighbor": True}
    _, got = topotest.run_and_expect(ups, want, count=60, wait=1)
    assert got == want, "bmp1 lacks Peer Ups of viewn: %s" % got


def test_router_id_waits_for_neighbor():
    """zebra's router ID changes. viewz takes it, viewn keeps its own while
    its neighbor is up."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    r1.cmd_raises("ip address add {}/32 dev lo".format(NEW_ID))

    _, got = topotest.run_and_expect(
        lambda: _router_id(r1, "viewz"), NEW_ID, count=60, wait=1
    )
    assert got == NEW_ID, "viewz runs with %s, not zebra's %s" % (got, NEW_ID)
    assert _neighbor_state(r1) == "Established", "viewn's neighbor went down"
    got = _router_id(r1, "viewn")
    assert got == OLD_ID, "viewn runs with %s while its neighbor is up" % got


def test_deleted_view_ends_with_peer_down():
    """viewn is deleted. bmp1 gets one Peer Down of its neighbor, for the
    deletion and at its time, then the Peer Down of its Loc-RIB under the
    router ID of its Peer Up, and nothing of viewn after that."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    # the session is old enough for its start to be told from the deletion
    def old_enough():
        n = _neighbor(r1)
        if n is None or n.get("bgpState") != "Established":
            return None
        return n.get("bgpTimerUpMsec", 0) >= MIN_UPTIME_MS

    _, old = topotest.run_and_expect(old_enough, True, count=30, wait=1)
    assert old, "viewn's neighbor is not up for %d ms: %s" % (
        MIN_UPTIME_MS,
        _neighbor(r1),
    )
    neighbor = _neighbor(r1)
    assert (
        neighbor.get("lastResetDueTo") == REMOTE_RESET
    ), "viewn's neighbor's last reset is %s, not R2's" % neighbor.get("lastResetDueTo")

    base_seq = _mark(tgen, r1, "172.31.0.1/32")
    deleting = time.time()
    _configure(r1, ["no router bgp {} view viewn".format(VIEWN_AS)])
    deleted = time.time()

    def viewn_configured():
        "Whether viewn's own block is in the running configuration."
        config = _running_config(r1)
        if config is None:
            return None
        head = "router bgp {} view viewn".format(VIEWN_AS)
        return any(line.strip() == head for line in config.splitlines())

    _, still = topotest.run_and_expect(viewn_configured, False, count=30, wait=1)
    assert still is False, "viewn is not deleted (running configuration: %s)" % still

    # what bgpd sent of viewn's deletion went out before this route
    end_seq = _mark(tgen, r1, "172.31.0.2/32")
    msgs = [m for m in _messages(tgen, base_seq) if m["seq"] < end_seq]

    locrib = [m for m in msgs if _viewn_locrib(m)]
    kinds = [m.get("bmp_log_type") for m in locrib]
    assert kinds, "bmp1 got nothing of viewn's Loc-RIB after its deletion"
    assert (
        kinds[-1] == "peer down"
    ), "the last Loc-RIB notification of the deleted viewn is %s: %s" % (
        kinds[-1],
        [(m.get("bmp_log_type"), m.get("peer_bgp_id")) for m in locrib],
    )

    down = next(i for i, m in enumerate(msgs) if _viewn_locrib(m))
    assert (
        msgs[down].get("bmp_log_type") == "peer down"
    ), "viewn's first Loc-RIB message after its deletion is %s" % msgs[down].get(
        "bmp_log_type"
    )
    assert (
        msgs[down].get("peer_bgp_id") == OLD_ID
    ), "viewn's Peer Down carries the router ID %s, its Peer Up %s" % (
        msgs[down].get("peer_bgp_id"),
        OLD_ID,
    )
    after = [m for m in msgs[down + 1 :] if _viewn_locrib(m) or _viewn_neighbor(m)]
    assert after == [], "%d messages of viewn follow its Peer Down, first: %s" % (
        len(after),
        after[:1],
    )

    neighbor = [m.get("bmp_log_type") for m in _messages(tgen) if _viewn_neighbor(m)]
    assert neighbor and neighbor[-1] == "peer down", (
        "bmp1's last message of viewn's neighbor is not its Peer Down: %s" % neighbor
    )

    downs = [
        m for m in msgs if _viewn_neighbor(m) and m.get("bmp_log_type") == "peer down"
    ]
    assert len(downs) == 1, "bmp1 got %d Peer Downs of viewn's neighbor: %s" % (
        len(downs),
        downs,
    )
    assert (
        downs[0].get("reason") == BMP_PEERDOWN_ENDMONITOR
    ), "the neighbor's Peer Down has reason %s, not the end of monitoring (%d)" % (
        downs[0].get("reason"),
        BMP_PEERDOWN_ENDMONITOR,
    )
    when = _peer_down_time(downs[0])
    assert (
        deleting - 1 <= when <= deleted + 1
    ), "the neighbor's Peer Down is timed %s, viewn was deleted between %s and %s" % (
        downs[0]["timestamp"],
        datetime.fromtimestamp(deleting),
        datetime.fromtimestamp(deleted),
    )


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
