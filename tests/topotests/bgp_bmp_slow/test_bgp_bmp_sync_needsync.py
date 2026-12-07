#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# What a BMP collector gets of the routes of an instance that stays while a
# family waits for the table sync of another instance.
#
#   +------+         +------+
#   | bmp1 | --s1--- |  R1  |  (-M bmp; default instance, view viewa)
#   +------+         +------+
#
# One session to bmp1, Loc-RIB of IPv4 and IPv6 unicast of the default
# instance. bmp1 has a small receive buffer, and the test stops and continues
# its process (hold/release), so that r1's sync stops in the middle of
# viewa's IPv4 table and stays there.
#
# The import of viewa asks for a sync of each family. IPv6 waits for it while
# the sync stands in viewa's IPv4 table. The default instance's IPv6 RIB was
# synced before and its sync is not asked for again: a route of it that is
# added or withdrawn while IPv6 waits reaches the collector.
#
# - The import of viewa is removed while the sync stands in it, then a route
#   is added and one withdrawn, both before the collector reads again.
# - The import of viewa is added and the sync stands in it, then a route is
#   added and one withdrawn, both before the collector reads again.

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
NVIEWA = 4000


def _viewa_prefix(i):
    return "172.20.{}.{}/32".format(i // 256, i % 256)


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
        os.path.join(CWD, "sync_needsync/r1/frr.conf"),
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


def _locrib(tgen, kind, after=-1):
    "{prefix} of the Loc-RIB messages of kind (update, withdraw) after seq after."
    return {
        m["ip_prefix"]
        for m in _messages(tgen)
        if m.get("seq", -1) > after
        and m.get("bmp_log_type") == kind
        and m.get("policy") == "loc-rib"
        and "ip_prefix" in m
    }


def _vtysh_json(router, command):
    try:
        return json.loads(router.vtysh_cmd(command))
    except ValueError:
        return {}


def _configure(router, lines):
    router.vtysh_cmd("\n".join(["configure terminal"] + lines + ["end"]) + "\n")


def _target(lines):
    return ["router bgp 65001", " bmp targets t"] + ["  " + line for line in lines]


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


def _mark(tgen, router, prefix):
    """Adds an IPv4 route of the default instance and returns its seq at
    bmp1. What the session sent before the route was added has a lower seq."""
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


def _ipv6_prefixes(router):
    "{prefix} of r1's IPv6 unicast table, None unless bgpd answered with it."
    out = _vtysh_json(router, "show bgp ipv6 unicast json")
    routes = out.get("routes") if isinstance(out, dict) else None
    return set(routes) if isinstance(routes, dict) else None


def _change_ipv6(router, add, withdraw):
    """Adds the IPv6 network add and removes withdraw in the default instance,
    and waits until r1's table has made both changes."""
    _configure(
        router,
        [
            "router bgp 65001",
            " address-family ipv6 unicast",
            "  network " + add,
            "  no network " + withdraw,
            " exit-address-family",
            "exit",
        ],
    )

    def changed():
        prefixes = _ipv6_prefixes(router)
        return prefixes is not None and add in prefixes and withdraw not in prefixes

    _, ok = topotest.run_and_expect(changed, True, count=60, wait=1)
    assert ok, "r1's IPv6 table is %s" % _ipv6_prefixes(router)


def _expect_view_routes(router, count):
    def check():
        out = _vtysh_json(router, "show bgp view viewa ipv4 unicast json")
        routes = out.get("routes") if isinstance(out, dict) else None
        return len(routes) if isinstance(routes, dict) else None

    _, got = topotest.run_and_expect(check, count, count=120, wait=1)
    assert got == count, "viewa has %s IPv4 routes, not %d" % (got, count)


def _hold_in_viewa(router, base):
    """Waits until the session stands still with data queued. It stands in
    viewa's IPv4 table when at least two and fewer than viewa's routes went
    out since base."""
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


def _expect_ipv6_at_collector(tgen, base_seq, added, withdrawn):
    def check():
        return {
            "added": added in _locrib(tgen, "update", base_seq),
            "withdrawn": withdrawn in _locrib(tgen, "withdraw", base_seq),
        }

    want = {"added": True, "withdrawn": True}
    _, got = topotest.run_and_expect(check, want, count=60, wait=1)
    assert (
        got == want
    ), "bmp1 did not get the IPv6 route %s or the withdrawal of %s: %s" % (
        added,
        withdrawn,
        got,
    )


def test_session_up():
    "The session syncs the default instance's routes."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    _configure(
        r1,
        [
            "router bgp 65010 view viewa",
            " address-family ipv4 unicast",
        ]
        + ["  network {}".format(_viewa_prefix(i)) for i in range(NVIEWA)]
        + [" exit-address-family", "exit"],
    )
    _expect_view_routes(r1, NVIEWA)

    _configure(
        r1,
        _target(
            [
                "bmp monitor ipv4 unicast loc-rib",
                "bmp monitor ipv6 unicast loc-rib",
                "bmp connect {} port {} min-retry 1000 max-retry 10000".format(
                    BMP_IP, BMP_PORT
                ),
            ]
        ),
    )

    want = {"172.30.0.1/32", "2001:db8:30::/64", "2001:db8:32::/64"}

    def missing():
        return sorted(want - _locrib(tgen, "update"))

    _, got = topotest.run_and_expect(missing, [], count=60, wait=1)
    assert got == [], "bmp1 did not get the routes %s" % got


def test_import_removed_while_family_waits():
    """The import of viewa is removed while the sync stands in its IPv4
    table. While the collector is held, an IPv6 route of the default instance
    is added and one is withdrawn: both reach the collector."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    bmp1 = tgen.gears["bmp1"]

    base_seq = _mark(tgen, r1, "172.31.0.1/32")
    base = _session(r1)["monsent"]
    assert bmp1.hold(), "bmp1 could not be held"
    try:
        _configure(r1, _target(["bmp import-vrf-view viewa"]))
        _hold_in_viewa(r1, base)
        _configure(r1, _target(["no bmp import-vrf-view viewa"]))
        _change_ipv6(r1, "2001:db8:40::/64", "2001:db8:30::/64")
    finally:
        bmp1.release()

    _expect_ipv6_at_collector(tgen, base_seq, "2001:db8:40::/64", "2001:db8:30::/64")


def test_import_added_while_family_waits():
    """The import of viewa is added and the sync stands in its IPv4 table.
    While the collector is held, an IPv6 route of the default instance is
    added and one is withdrawn: both reach the collector."""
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
        _change_ipv6(r1, "2001:db8:41::/64", "2001:db8:32::/64")
    finally:
        bmp1.release()

    _expect_ipv6_at_collector(tgen, base_seq, "2001:db8:41::/64", "2001:db8:32::/64")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
