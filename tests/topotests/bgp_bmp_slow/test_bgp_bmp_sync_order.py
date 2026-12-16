#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# A change queued while a BMP session's table sync is under way goes out
# unless the rest of the walk still sends it. Whether the walk is past the
# change is decided in the walk's own order: RD by RD, and in the order of
# the table, not by comparing prefixes alone.
#
#   +----------+
#   | bmp_vpn  |\
#   +----------+ \        +------+
#                  s1 --- |  R1  |  (-M bmp, its own networks)
#   +----------+ /        +------+
#   | bmp_uni  |/
#   +----------+
#   (and bmp_va, bmp_ua on s1 for the routes ahead of a walk)
#
# The collectors log all they get, have a small receive buffer, and are
# held (stopped and continued) by the test, so that r1's sync stops in the
# middle of a table and stays there.
#
# - IPv4 VPN: RD 7:6 has the route X, 10.1.1.128/25, RD 7:7 thousands of
#   /24 routes. The walk sends X, goes on to RD 7:7 and stands there. X is
#   withdrawn: the walk will not come back to RD 7:6, so the withdrawal goes
#   out, although X is longer than the /24 the walk stands at.
# - IPv4 unicast, a trie: X is 10.1.1.128/25 again, and thousands of /24
#   routes under 20.0.0.0/8 follow it in the trie. The walk sends X and
#   stands among the /24 routes. X is withdrawn: the withdrawal goes out.
# - A route Y that the first walk sent and the restarted walk has not reached
#   yet, in either table, is withdrawn: the withdrawal goes out, as the
#   collector holds Y from the first walk and the restarted walk no longer
#   finds it.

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

from lib.mgmt_edit import config_loads_ok
from .slowmodel import (
    bound_send_buffer,
    BGPD_MODEL,
    connect,
    networks,
    station_group_merge,
    station_group_remove,
    vpn_networks,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

VPN_IP = "192.0.2.10"
UNI_IP = "192.0.2.11"
# a collector takes one session: the tests of a route ahead of the walk
# have their own
VPN_AHEAD_IP = "192.0.2.12"
UNI_AHEAD_IP = "192.0.2.13"
COLLECTORS = {
    "bmp_vpn": VPN_IP,
    "bmp_uni": UNI_IP,
    "bmp_va": VPN_AHEAD_IP,
    "bmp_ua": UNI_AHEAD_IP,
}
BMP_PORT = 1789
RCVBUF = 4096
X = "10.1.1.128/25"
RD_BEFORE = "7:6"
RD_HELD = "7:7"
NHELD = 4000


def build_topo(tgen):
    tgen.add_router("r1")
    s1 = tgen.add_switch("s1")
    s1.add_link(tgen.gears["r1"])
    for name, ip in COLLECTORS.items():
        tgen.add_bmp_server(name, ip=ip, defaultRoute="via 192.0.2.1", port=BMP_PORT)
        s1.add_link(tgen.gears[name])


def _log(tgen, name):
    return os.path.join(tgen.logdir, name, "bmp.log")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    bound_send_buffer(tgen.gears["r1"])

    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "sync_order/r1/frr.conf"),
        [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, BGPD_MODEL)],
    )
    tgen.start_router()
    config_loads_ok(tgen.gears["r1"])

    for name in COLLECTORS:
        tgen.gears[name].start(log_file=_log(tgen, name), rcvbuf=RCVBUF)


def teardown_module(_mod):
    tgen = get_topogen()
    for name in COLLECTORS:
        tgen.gears[name].stop()
    tgen.stop_topology()


def _logged(tgen, name):
    "The messages the library collector name logged."
    out = tgen.gears[name].run("cat {} 2>/dev/null".format(_log(tgen, name)))
    msgs = []
    for line in out.splitlines():
        try:
            msgs.append(json.loads(line))
        except ValueError:
            continue
    return msgs


def _locrib(tgen, name, kind, after=-1):
    "{(rd, prefix)} of the Loc-RIB messages of kind name logged after seq after."
    return {
        (m.get("rd"), m["ip_prefix"])
        for m in _logged(tgen, name)
        if m.get("seq", -1) > after
        and m.get("bmp_log_type") == kind
        and m.get("policy") == "loc-rib"
        and "ip_prefix" in m
    }


def _last_seq(tgen, name):
    return max((m.get("seq", -1) for m in _logged(tgen, name)), default=-1)


def _sessions(router):
    """`show bmp` connected-client lines -> {ip: {monsent, byteq, byteqkernel}}."""
    out = router.vtysh_cmd("show bmp")
    res = {}
    for line in out.splitlines():
        f = line.split()
        # "<ip>:<port> <uptime> <MonSent> <MirrSent> <MirrLost> <ByteSent> <ByteQ> <ByteQKernel>"
        if len(f) >= 8 and ":" in f[0] and re.match(r"^\d+:\d+", f[1]):
            try:
                res[f[0].rsplit(":", 1)[0]] = {
                    "monsent": int(f[2]),
                    "byteq": int(f[6]),
                    "byteqkernel": int(f[7]),
                }
            except ValueError:
                continue
    return res


def _monsent(router, ip):
    client = _sessions(router).get(ip)
    return client["monsent"] if client else None


def _standing(router, ip):
    """Waits until the session to ip, its collector held, stands still with
    data queued, and returns its MonSent."""
    seen = []

    def check():
        client = _sessions(router).get(ip)
        logger.info("bmp session to %s: %s" % (ip, client))
        if client is None or (client["byteq"] == 0 and client["byteqkernel"] == 0):
            seen.clear()
            return False
        seen.append(client["monsent"])
        return len(seen) >= 3 and seen[-1] == seen[-2] == seen[-3]

    _, ok = topotest.run_and_expect(check, True, count=60, wait=1)
    assert ok, "the session to %s does not stand still" % ip
    return seen[-1]


def _expect_logged(tgen, name, kind, want, after, what):
    def missing():
        return sorted(want - _locrib(tgen, name, kind, after), key=str)

    _, got = topotest.run_and_expect(missing, [], count=120, wait=1)
    assert got == [], "%s: %s did not get the %s of %d routes, first %s" % (
        what,
        name,
        kind,
        len(got),
        got[:3],
    )


def _withdrawn_during_the_walk(tgen, name, ip, family, routes, x_key, withdraw):
    """A session of name at ip monitors the Loc-RIB of family and syncs routes.
    Its sync is restarted with the collector held: the walk stands still in
    the middle of the routes. withdraw() takes x_key away, which the walk
    passed or has still to reach. After the release name gets the withdrawal
    of x_key."""
    r1 = tgen.gears["r1"]
    held = tgen.gears[name]
    group = name

    start_seq = _last_seq(tgen, name)
    station_group_merge(
        r1,
        group,
        {
            "monitor": [{"address-family": family, "loc-rib": True}],
            "connect": [connect(ip, BMP_PORT, 1000, 10000)],
        },
    )
    _expect_logged(tgen, name, "update", routes, start_seq, "first walk")
    base_seq = _last_seq(tgen, name)

    restart = _monsent(r1, ip)
    assert restart is not None, "the session to %s is gone" % ip
    assert held.hold(), "%s could not be held" % name
    try:
        # a restarted sync of family: the walk stops in the middle of the
        # routes when the socket buffers are full
        station_group_merge(
            r1,
            group,
            {"monitor": [{"address-family": family, "adj-rib-in-post-policy": True}]},
        )
        sent = _standing(r1, ip) - restart
        logger.info("held after %d messages of the restarted walk" % sent)
        assert (
            2 < sent < NHELD
        ), "the walk does not stand in the middle: %d messages after the restart" % (
            sent
        )
        withdraw()
    finally:
        held.release()

    _expect_logged(tgen, name, "update", routes - {x_key}, base_seq, "restarted walk")
    _expect_logged(
        tgen, name, "withdraw", {x_key}, base_seq, "withdrawn behind the walk"
    )
    station_group_remove(r1, group)


def _held_vpn_prefix(i):
    return "10.{}.{}.0/24".format(i // 256, i % 256)


def _held_uni_prefix(i):
    return "20.{}.{}.0/24".format(i // 256, i % 256)


def test_withdrawal_in_an_rd_walked_before():
    """The walk stands in RD 7:7 when the route X of RD 7:6, walked before,
    is withdrawn: the withdrawal goes out."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    held = [(RD_HELD, _held_vpn_prefix(i)) for i in range(NHELD)]
    vpn_networks(r1, [(RD_BEFORE, X)] + held)
    routes = {(RD_BEFORE, X)} | set(held)
    _withdrawn_during_the_walk(
        tgen,
        "bmp_vpn",
        VPN_IP,
        "ipv4-vpn",
        routes,
        (RD_BEFORE, X),
        lambda: vpn_networks(r1, [(RD_BEFORE, X)], False),
    )
    vpn_networks(r1, held, False)


def test_withdrawal_earlier_in_the_trie():
    """The walk of IPv4 unicast stands among the /24 routes under
    20.0.0.0/8 when X, before them in the trie and longer than they are, is
    withdrawn: the withdrawal goes out."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    held = [_held_uni_prefix(i) for i in range(NHELD)]
    networks(r1, [X] + held)
    routes = {(None, X)} | {(None, p) for p in held}
    _withdrawn_during_the_walk(
        tgen,
        "bmp_uni",
        UNI_IP,
        "ipv4-unicast",
        routes,
        (None, X),
        lambda: networks(r1, [X], False),
    )
    networks(r1, held, False)


def test_withdrawal_ahead_of_a_restarted_walk_in_an_rd():
    """The restarted walk stands in RD 7:7 when its last route, which the
    first walk sent, is withdrawn: the withdrawal goes out."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    held = [(RD_HELD, _held_vpn_prefix(i)) for i in range(NHELD)]
    vpn_networks(r1, held)
    last = held[-1]
    _withdrawn_during_the_walk(
        tgen,
        "bmp_va",
        VPN_AHEAD_IP,
        "ipv4-vpn",
        set(held),
        last,
        lambda: vpn_networks(r1, [last], False),
    )
    vpn_networks(r1, held[:-1], False)


def test_withdrawal_ahead_of_a_restarted_walk_in_the_trie():
    """The restarted walk of IPv4 unicast stands among the /24 routes under
    20.0.0.0/8 when the last of them, which the first walk sent, is
    withdrawn: the withdrawal goes out."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    held = [_held_uni_prefix(i) for i in range(NHELD)]
    networks(r1, held)
    last = held[-1]
    _withdrawn_during_the_walk(
        tgen,
        "bmp_ua",
        UNI_AHEAD_IP,
        "ipv4-unicast",
        {(None, p) for p in held},
        (None, last),
        lambda: networks(r1, [last], False),
    )
    networks(r1, held[:-1], False)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
