#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# A table sync of an instance ends with its walk: a later sync of another
# instance does not walk it again, and its live withdrawals reach the
# collector while a family waits for that later sync.
#
#   +------+         +------+
#   | bmp1 | --s1--- |  R1  |  (-M bmp; default instance, views viewa, viewb)
#   +------+         +------+
#
# One session to bmp1, Loc-RIB of IPv4 and IPv6 unicast. The target imports
# viewa from the start: the first sync of each family walks the default
# instance, then viewa. Then the import of viewb is added while bmp1 is held
# (a small receive buffer, its process stopped), so that the IPv4 sync stops
# in viewb's table and IPv6 waits for its own sync of viewb. A route of the
# default instance withdrawn meanwhile reaches the collector: no walk of the
# default instance is coming, and a walk would only send the routes left.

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
NVIEWB = 4000
IANA_AFI_IPV6 = 2
IANA_SAFI_UNICAST = 1


def _viewb_prefix(i):
    return "172.22.{}.{}/32".format(i // 256, i % 256)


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
        os.path.join(CWD, "sync_request_ends/r1/frr.conf"),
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


def _ipv6_eors(tgen):
    "The number of IPv6 unicast Loc-RIB End-of-RIB markers bmp1 got."
    return sum(
        1
        for m in _messages(tgen)
        if m.get("bmp_log_type") == "withdraw"
        and m.get("policy") == "loc-rib"
        and m.get("afi") == IANA_AFI_IPV6
        and m.get("safi") == IANA_SAFI_UNICAST
        and "ip_prefix" not in m
    )


def _configure(router, lines):
    out = router.vtysh_cmd("\n".join(["configure terminal"] + lines + ["end"]) + "\n")
    assert "%" not in out, "r1 refused the configuration: %s" % out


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
    out = router.vtysh_json("show bgp ipv6 unicast json")
    routes = out.get("routes") if out is not None else None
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


def _expect_view_routes(router, view, count):
    def check():
        out = router.vtysh_json("show bgp view {} ipv4 unicast json".format(view))
        routes = out.get("routes") if out is not None else None
        return len(routes) if isinstance(routes, dict) else None

    _, got = topotest.run_and_expect(check, count, count=120, wait=1)
    assert got == count, "%s has %s IPv4 routes, not %d" % (view, got, count)


def _hold_in_viewb(router, base):
    """Waits until the session stands still with data queued. It stands in
    viewb's IPv4 table when at least two and fewer than viewb's routes went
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
    logger.info("held after %d messages of viewb's %d routes" % (sent, NVIEWB))
    assert 2 <= sent < NVIEWB - 1, (
        "the sync is not held in viewb's table: %d messages after the import" % sent
    )


def test_session_up():
    """The session's first sync walks the default instance and viewa in each
    family, and ends: both IPv6 End-of-RIB markers reach bmp1."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    _configure(
        r1,
        [
            "router bgp 65020 view viewb",
            " address-family ipv4 unicast",
        ]
        + ["  network {}".format(_viewb_prefix(i)) for i in range(NVIEWB)]
        + [" exit-address-family", "exit"],
    )
    _expect_view_routes(r1, "viewb", NVIEWB)

    _configure(
        r1,
        _target(
            [
                "bmp monitor ipv4 unicast loc-rib",
                "bmp monitor ipv6 unicast loc-rib",
                "bmp import-vrf-view viewa",
                "bmp connect {} port {} min-retry 1000 max-retry 10000".format(
                    BMP_IP, BMP_PORT
                ),
            ]
        ),
    )

    want = {
        "172.30.0.1/32",
        "2001:db8:30::/64",
        "2001:db8:32::/64",
        "172.21.0.1/32",
        "2001:db8:21::/64",
    }

    def synced():
        return {
            "missing": sorted(want - _locrib(tgen, "update")),
            "ipv6 end-of-rib": _ipv6_eors(tgen),
        }

    expect = {"missing": [], "ipv6 end-of-rib": 2}
    _, got = topotest.run_and_expect(synced, expect, count=60, wait=1)
    assert got == expect, "the first sync did not end at bmp1: %s" % got


def test_withdrawal_while_family_waits_for_new_import():
    """The import of viewb is added and the IPv4 sync stands in its table.
    While the collector is held, an IPv6 route of the default instance is
    withdrawn and one added: both reach the collector."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    bmp1 = tgen.gears["bmp1"]

    base_seq = _mark(tgen, r1, "172.31.0.1/32")
    session = _session(r1)
    assert session is not None, "r1 has no session to bmp1"
    base = session["monsent"]
    assert bmp1.hold(), "bmp1 could not be held"
    try:
        _configure(r1, _target(["bmp import-vrf-view viewb"]))
        _hold_in_viewb(r1, base)
        _change_ipv6(r1, "2001:db8:41::/64", "2001:db8:30::/64")
    finally:
        bmp1.release()

    def check():
        return {
            "added": "2001:db8:41::/64" in _locrib(tgen, "update", base_seq),
            "withdrawn": "2001:db8:30::/64" in _locrib(tgen, "withdraw", base_seq),
        }

    want = {"added": True, "withdrawn": True}
    _, got = topotest.run_and_expect(check, want, count=60, wait=1)
    assert got == want, (
        "bmp1 did not get the IPv6 changes of the default instance: %s" % got
    )


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
