#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Where a BMP session's table sync goes when the set of what it walks
# changes under it.
#
#   +------+         +------+
#   | bmp1 | --s1--- |  R1  |  (-M bmp; default instance, views viewa, viewb, viewc)
#   +------+         +------+
#
# One session to bmp1 for the whole module, Loc-RIB of IPv4 and IPv6 unicast
# and IPv4 VPN. bmp1 has a small receive buffer, and the test stops and
# continues its process (hold/release), so that r1's sync stops in the middle
# of an instance's table and stays there.
#
# - The default instance has a VPN default route of its own under two RDs.
#   The sync sends both: the walk starts the second RD with no peer behind it.
# - A view has no VRF that could be down. The import of viewc sends its Peer
#   Up before its routes, and its Peer Down comes with the removal of the
#   import and not before.
# - The target imports viewa and viewb. While the sync stands in viewa, the
#   import of viewa is removed. After viewa's Peer Down nothing of viewa
#   follows, and viewb is synced. A withdrawal of viewa queued before is
#   not sent: it is the default route, which the walk of viewb has passed
#   when the queue is written, so only the import's removal keeps it back.
# - viewa is imported again and deleted while the sync stands in it. The
#   families that waited for viewa go live: a new IPv6 route of the default
#   instance reaches the collector. The deletion sends viewa's Peer Down once
#   and nothing of viewa follows it.
# - The import of the deleted viewa can be removed, and leaves the running
#   configuration.

import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../lib/"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

BMP_IP = "192.0.2.10"
BMP_PORT = 1789
RCVBUF = 4096
VIEWC_ID = "10.0.0.3"
VIEWA_DEFAULT = "0.0.0.0/0"
# the BGP IDs of the instances that stay: the default instance, viewb, viewc
STAYING_IDS = ("192.0.2.1", "10.0.0.2", VIEWC_ID)
VIEWC_PREFIX = "172.22.0.1/32"
NVIEWA = 4000
NVIEWB = 50


def _viewa_prefix(i):
    return "172.20.{}.{}/32".format(i // 256, i % 256)


def _viewb_prefix(i):
    return "172.21.0.{}/32".format(i)


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_bmp_server("bmp1", ip=BMP_IP, defaultRoute="via 192.0.2.1", port=BMP_PORT)

    s1 = tgen.add_switch("s1")
    s1.add_link(tgen.gears["r1"])
    s1.add_link(tgen.gears["bmp1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "sync_walk/r1/frr.conf"),
        [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
    )
    tgen.start_router()

    tgen.gears["bmp1"].start(log_file=_log_file(tgen), rcvbuf=RCVBUF)


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.gears["bmp1"].stop()
    tgen.stop_topology()


def _log_file(tgen):
    return os.path.join(tgen.logdir, "bmp1", "bmp.log")


def _messages(tgen):
    "What bmp1 logged, in the order it received it."
    out = tgen.gears["bmp1"].run("cat {} 2>/dev/null".format(_log_file(tgen)))
    msgs = []
    for line in out.splitlines():
        try:
            msgs.append(json.loads(line))
        except ValueError:
            continue
    return sorted(msgs, key=lambda m: m.get("seq", -1))


def _mark(tgen, router, prefix):
    """Adds a route of the default instance and returns its seq at bmp1.
    What the session sent before the route was added has a lower seq,
    whatever the tests before have left behind."""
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


def _locrib_updates(msgs, after):
    "{(rd, prefix)} of the Loc-RIB updates after seq after."
    return {
        (m.get("rd"), m["ip_prefix"])
        for m in msgs
        if m.get("seq", -1) > after
        and m.get("bmp_log_type") == "update"
        and m.get("policy") == "loc-rib"
        and "ip_prefix" in m
    }


def _instance_messages(tgen, bgp_id, after=-1):
    "The messages of the instance with BGP ID bgp_id after seq after."
    return [
        m
        for m in _messages(tgen)
        if m.get("seq", -1) > after and m.get("peer_bgp_id") == bgp_id
    ]


def _not_staying(tgen, after):
    """The messages after seq after of an instance that does not stay: of a
    Loc-RIB other than those of STAYING_IDS, and of any neighbor."""
    return [
        m
        for m in _messages(tgen)
        if m.get("seq", -1) > after
        and "peer_type" in m
        and (m.get("policy") != "loc-rib" or m.get("peer_bgp_id") not in STAYING_IDS)
    ]


def _running_config(router):
    """bgpd's running configuration, None unless bgpd answered with one that
    has the target: a failed or empty show proves nothing."""
    out = router.vtysh_cmd("show running-config bgpd")
    return out if "router bgp 65001" in out and " bmp targets t" in out else None


def _peer_down_after_routes(msgs):
    """The index in msgs, the messages of one instance, of its first Peer
    Down that follows a route of it, None where there is none. The import
    sends the instance's Peer Up before any route of it: this Peer Down is
    the one of the import's removal or of the instance's deletion."""
    routed = False
    for i, m in enumerate(msgs):
        if m.get("bmp_log_type") == "update" and "ip_prefix" in m:
            routed = True
        elif routed and m.get("bmp_log_type") == "peer down":
            return i
    return None


def _vtysh_json(router, command):
    try:
        return json.loads(router.vtysh_cmd(command))
    except ValueError:
        return {}


def _session(router):
    """The `show bmp` line of the session to bmp1: {monsent, byteq,
    byteqkernel}, None while there is none."""
    for line in router.vtysh_cmd("show bmp").splitlines():
        f = line.split()
        # "<ip>:<port> <uptime> <MonSent> <MirrSent> <MirrLost> <ByteSent> <ByteQ> <ByteQKernel>"
        if len(f) >= 8 and f[0].rsplit(":", 1)[0] == BMP_IP:
            if not re.match(r"^\d+:\d+", f[1]):
                continue
            try:
                return {
                    "monsent": int(f[2]),
                    "byteq": int(f[6]),
                    "byteqkernel": int(f[7]),
                }
            except ValueError:
                continue
    return None


def _configure(router, lines):
    router.vtysh_cmd("\n".join(["configure terminal"] + lines + ["end"]) + "\n")


def _target(lines):
    return ["router bgp 65001", " bmp targets t"] + ["  " + line for line in lines]


def _view_networks(asn, view, prefixes, remove=False):
    no = "no " if remove else ""
    return (
        ["router bgp {} view {}".format(asn, view), " address-family ipv4 unicast"]
        + ["  {}network {}".format(no, p) for p in prefixes]
        + [" exit-address-family", "exit"]
    )


def _expect_view_routes(router, view, count):
    def check():
        routes = _vtysh_json(
            router, "show bgp view {} ipv4 unicast json".format(view)
        ).get("routes", {})
        return len(routes)

    _, got = topotest.run_and_expect(check, count, count=120, wait=1)
    assert got == count, "{} has {} IPv4 routes, not {}".format(view, got, count)


def _hold_in_viewa(router, base):
    """Waits until the session stands still with data queued, and returns
    the messages sent since base. It stands in viewa's IPv4 table when at
    least two and fewer than viewa's routes went out."""
    seen = []

    def check():
        s = _session(router)
        logger.info("bmp session: %s" % s)
        if s is None or (s["byteq"] == 0 and s["byteqkernel"] == 0):
            seen.clear()
            return False
        seen.append(s["monsent"])
        return len(seen) >= 3 and seen[-1] == seen[-2] == seen[-3]

    _, ok = topotest.run_and_expect(check, True, count=60, wait=1)
    assert ok, "the session to bmp1 does not stand still: %s" % _session(router)
    sent = seen[-1] - base
    logger.info("held after %d messages of viewa's %d routes" % (sent, NVIEWA))
    assert 2 <= sent < NVIEWA - 1, (
        "the sync is not held in viewa's table: %d messages after the import" % sent
    )


def test_session_up():
    "The routes are there before the session starts, its sync sends them."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def vpn_defaults():
        rds = (
            _vtysh_json(r1, "show bgp ipv4 vpn json")
            .get("routes", {})
            .get("routeDistinguishers", {})
        )
        return sorted(rd for rd in rds if "0.0.0.0/0" in rds[rd])

    _, got = topotest.run_and_expect(vpn_defaults, ["7:7", "7:8"], count=60, wait=1)
    assert got == ["7:7", "7:8"], "r1's VPN default routes are under %s" % got

    _configure(
        r1,
        _target(
            [
                "bmp monitor ipv4 unicast loc-rib",
                "bmp monitor ipv6 unicast loc-rib",
                "bmp monitor ipv4 vpn loc-rib",
                "bmp connect {} port {} min-retry 1000 max-retry 10000".format(
                    BMP_IP, BMP_PORT
                ),
            ]
        ),
    )

    def up():
        return _session(r1) is not None

    _, ok = topotest.run_and_expect(up, True, count=60, wait=1)
    assert ok, "no BMP session to bmp1"


def test_vpn_default_route_under_each_rd():
    """The VPN default route of the same peer under two RDs: the sync sends
    it under both. The walk of the second RD must not start with the peer
    position of the first."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    want = {
        ("7:7", "0.0.0.0/0"),
        ("7:8", "0.0.0.0/0"),
        (None, "172.30.0.1/32"),
        (None, "2001:db8:30::/64"),
    }

    def check():
        return sorted(want - _locrib_updates(_messages(tgen), -1), key=str)

    _, missing = topotest.run_and_expect(check, [], count=60, wait=1)
    assert missing == [], "bmp1 did not get the Loc-RIB routes %s" % missing


def test_view_import_sends_peer_up():
    """A view has no VRF that could be down: its Loc-RIB is up while the view
    exists. The import of viewc sends viewc's Peer Up before its routes, and
    viewc's Peer Down comes with the removal of the import, not before."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    _expect_view_routes(r1, "viewc", 1)
    _configure(r1, _target(["bmp import-vrf-view viewc"]))

    def route_missing():
        return (None, VIEWC_PREFIX) not in _locrib_updates(_messages(tgen), -1)

    _, missing = topotest.run_and_expect(route_missing, False, count=60, wait=1)
    assert not missing, "the route of viewc did not reach bmp1"

    kinds = [m.get("bmp_log_type") for m in _instance_messages(tgen, VIEWC_ID)]
    assert kinds[0] == "peer up", "bmp1 got viewc's %s first, not its Peer Up: %s" % (
        kinds[0],
        kinds,
    )
    assert "peer down" not in kinds, "Peer Down of the imported viewc: %s" % kinds

    _configure(r1, _target(["no bmp import-vrf-view viewc"]))

    def last_kind():
        msgs = _instance_messages(tgen, VIEWC_ID)
        return msgs[-1].get("bmp_log_type") if msgs else None

    _, last = topotest.run_and_expect(last_kind, "peer down", count=30, wait=1)
    assert last == "peer down", "bmp1 got no Peer Down of viewc after the removal"
    kinds = [m.get("bmp_log_type") for m in _instance_messages(tgen, VIEWC_ID)]
    assert kinds.count("peer down") == 1, "bmp1 got viewc's %s" % kinds


def test_import_removed_while_walked():
    """The import of viewa is removed while the sync stands in viewa's table.
    After viewa's Peer Down nothing of viewa reaches the collector, neither
    the rest of its table nor the withdrawal of its default route queued
    before, and viewb, imported after it, is synced."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    bmp1 = tgen.gears["bmp1"]

    _configure(
        r1,
        _view_networks(
            65010, "viewa", [VIEWA_DEFAULT] + [_viewa_prefix(i) for i in range(NVIEWA)]
        )
        + _view_networks(65020, "viewb", [_viewb_prefix(i) for i in range(NVIEWB)]),
    )
    _expect_view_routes(r1, "viewa", NVIEWA + 1)
    _expect_view_routes(r1, "viewb", NVIEWB)

    base_seq = _mark(tgen, r1, "172.31.0.1/32")
    base = _session(r1)["monsent"]
    assert bmp1.hold(), "bmp1 could not be held"
    try:
        _configure(
            r1, _target(["bmp import-vrf-view viewa", "bmp import-vrf-view viewb"])
        )
        _hold_in_viewa(r1, base)

        # viewa's default route went out first: its withdrawal is queued.
        # When the queue is written, the walk stands at the top of viewb's
        # table and counts the default route as passed.
        _configure(r1, _view_networks(65010, "viewa", [VIEWA_DEFAULT], True))
        _expect_view_routes(r1, "viewa", NVIEWA)
        _configure(r1, _target(["no bmp import-vrf-view viewa"]))
    finally:
        bmp1.release()

    want = {(None, _viewb_prefix(i)) for i in range(NVIEWB)}

    def viewb_missing():
        return len(want - _locrib_updates(_messages(tgen), base_seq))

    _, missing = topotest.run_and_expect(viewb_missing, 0, count=120, wait=1)
    assert missing == 0, "%d routes of viewb did not reach bmp1" % missing

    # the sync was held after routes of viewa went out: the Peer Down of the
    # removal follows them
    viewa = _not_staying(tgen, base_seq)
    down = _peer_down_after_routes(viewa)
    assert down is not None, "bmp1 got no Peer Down of viewa after its routes"
    owed = [
        m
        for m in viewa[:down]
        if m.get("bmp_log_type") == "update" and m.get("ip_prefix") == VIEWA_DEFAULT
    ]
    assert owed, "bmp1 did not get viewa's default route before its Peer Down"
    after = viewa[down + 1 :]
    assert after == [], "%d messages of viewa follow its Peer Down, first: %s" % (
        len(after),
        after[:1],
    )


def test_imported_instance_deleted_while_walked():
    """viewa is imported again and deleted while the sync stands in its IPv4
    table. IPv4 VPN and IPv6 waited for viewa alone: they go live, and a new
    IPv6 route of the default instance reaches the collector. The deletion
    sends viewa's Peer Down once, and nothing of viewa follows it."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    bmp1 = tgen.gears["bmp1"]

    base_seq = _mark(tgen, r1, "172.31.0.2/32")
    base = _session(r1)["monsent"]
    assert bmp1.hold(), "bmp1 could not be held"
    try:
        _configure(r1, _target(["bmp import-vrf-view viewa"]))
        _hold_in_viewa(r1, base)
        _configure(r1, ["no router bgp 65010 view viewa"])

        def viewa_configured():
            config = _running_config(r1)
            return None if config is None else "router bgp 65010 view viewa" in config

        _, still = topotest.run_and_expect(viewa_configured, False, count=30, wait=1)
        assert still is False, (
            "viewa is not deleted (running configuration: %s)" % still
        )
    finally:
        bmp1.release()

    _configure(
        r1,
        [
            "router bgp 65001",
            " address-family ipv6 unicast",
            "  network 2001:db8:31::/64",
            " exit-address-family",
            "exit",
        ],
    )

    def new_route_missing():
        return (None, "2001:db8:31::/64") not in _locrib_updates(
            _messages(tgen), base_seq
        )

    _, missing = topotest.run_and_expect(new_route_missing, False, count=60, wait=1)
    assert not missing, "the new IPv6 route of the default instance is not sent"

    # the sync was held after routes of viewa went out: the Peer Down of the
    # deletion follows them
    def deletion_down():
        return _peer_down_after_routes(_not_staying(tgen, base_seq))

    _, down = topotest.run_and_expect_type(deletion_down, int, count=30, wait=1)
    assert down is not None, "bmp1 got no Peer Down of the deleted viewa"
    viewa = _not_staying(tgen, base_seq)
    after = viewa[down + 1 :]
    assert after == [], "%d messages of viewa follow its Peer Down, first: %s" % (
        len(after),
        after[:1],
    )
    downs = [m for m in viewa if m.get("bmp_log_type") == "peer down"]
    assert len(downs) == 1, "bmp1 got %d Peer Downs of viewa" % len(downs)


def test_import_of_deleted_instance_removed():
    "The import of viewa, deleted before, is removed and leaves the configuration."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    line = "bmp import-vrf-view viewa"
    config = _running_config(r1)
    assert config is not None, "bgpd shows no running configuration with the target"
    assert line in config, "the import of viewa is not configured"
    _configure(r1, _target(["no " + line]))
    config = _running_config(r1)
    assert config is not None, "bgpd shows no running configuration with the target"
    assert (
        line not in config
    ), "the import of the deleted viewa stays in the running configuration"


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
