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
# and IPv4 VPN.
#
# - The default instance has a VPN default route of its own under two RDs.
#   The sync sends both: the walk starts the second RD with no peer behind it.
# - A view has no VRF that could be down. The import of viewc sends its Peer
#   Up before its routes, and its Peer Down comes with the removal of the
#   import and not before.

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

pytestmark = [pytest.mark.bgpd]

BMP_IP = "192.0.2.10"
BMP_PORT = 1789
VIEWC_ID = "10.0.0.3"
VIEWC_PREFIX = "172.22.0.1/32"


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

    tgen.gears["bmp1"].start(log_file=_log_file(tgen))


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


def _expect_view_routes(router, view, count):
    def check():
        routes = _vtysh_json(
            router, "show bgp view {} ipv4 unicast json".format(view)
        ).get("routes", {})
        return len(routes)

    _, got = topotest.run_and_expect(check, count, count=120, wait=1)
    assert got == count, "{} has {} IPv4 routes, not {}".format(view, got, count)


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


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
