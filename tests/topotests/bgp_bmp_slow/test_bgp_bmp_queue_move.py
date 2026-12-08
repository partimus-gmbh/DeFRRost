#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Two sessions of one BMP target read one queue. A route that changes while
# one session is held moves in the queue: the held session still gets every
# route queued behind it, and the final state of each.
#
#   +------+
#   | bmpa |--+
#   +------+  |     +------+          +------+
#             s1 ---|  R1  |----------|  R2  |
#   +------+  |     +------+          +------+
#   | bmpb |--+   (-M bmp)          (IPv4 routes, pre-policy at R1)
#   +------+
#
# One target, two collectors: bmpa reads at once, bmpb has a small receive
# buffer and is held. Monitored: IPv4 unicast pre-policy (R2's routes) and
# IPv6 unicast Loc-RIB (R1's own networks).
#
# While bmpb is held, R2 announces many IPv4 routes: the session to bmpb
# stops in their pre-policy messages, before its Loc-RIB queue. Then R1
# adds the IPv6 network X, then Y, and withdraws X, each after bmpa got the
# change before. When bmpb is released it gets Y and the withdrawal of X.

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

BMPA_IP = "192.0.2.10"
BMPB_IP = "192.0.2.11"
BMP_PORT = 1789
RCVBUF = 4096
NBURST = 4000

FIRST = "2001:db8:30::/64"
X = "2001:db8:41::/64"
Y = "2001:db8:42::/64"


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_bmp_server("bmpa", ip=BMPA_IP, defaultRoute="via 192.0.2.1", port=BMP_PORT)
    tgen.add_bmp_server("bmpb", ip=BMPB_IP, defaultRoute="via 192.0.2.1", port=BMP_PORT)

    s1 = tgen.add_switch("s1")
    s1.add_link(tgen.gears["r1"])
    s1.add_link(tgen.gears["bmpa"])
    s1.add_link(tgen.gears["bmpb"])

    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth1", "r2-eth0")


def _log_file(tgen, name):
    return os.path.join(tgen.logdir, name, "bmp.log")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "queue_move/r1/frr.conf"),
        [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "queue_move/r2/frr.conf"),
        [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, None)],
    )
    tgen.start_router()

    tgen.gears["bmpa"].start(log_file=_log_file(tgen, "bmpa"))
    tgen.gears["bmpb"].start(log_file=_log_file(tgen, "bmpb"), rcvbuf=RCVBUF)


def teardown_module(_mod):
    tgen = get_topogen()
    for name in ("bmpa", "bmpb"):
        tgen.gears[name].stop()
    tgen.stop_topology()


def _configure(router, lines):
    router.vtysh_cmd("\n".join(["configure terminal"] + lines + ["end"]) + "\n")


# The BMP configuration of the test, the only place that knows its syntax.


def _bmp_setup(router):
    "One target, both collectors."
    lines = [
        "router bgp 65001",
        " bmp targets t",
        "  bmp monitor ipv4 unicast pre-policy",
        "  bmp monitor ipv6 unicast loc-rib",
    ]
    for ip in (BMPA_IP, BMPB_IP):
        lines.append(
            "  bmp connect {} port {} min-retry 1000 max-retry 10000".format(
                ip, BMP_PORT
            )
        )
    _configure(router, lines)


# What the collectors and the routers show.


def _records(tgen, name):
    """What the collector logged, by seq, nothing before it logged anything.
    Strict: a line that is not JSON fails, except a last line still being
    written."""
    log = _log_file(tgen, name)
    if tgen.gears[name].run("test -f {} && echo yes".format(log)).strip() != "yes":
        return []
    text = tgen.gears[name].cmd_raises("cat {}".format(log))
    lines = text.split("\n")
    records = [json.loads(line) for line in lines[:-1] if line]
    return sorted(records, key=lambda m: m["seq"])


def _locrib(tgen, name, after=-1):
    "[(kind, prefix)] of the collector's Loc-RIB messages after seq after."
    return [
        (m["bmp_log_type"], m["ip_prefix"])
        for m in _records(tgen, name)
        if m["seq"] > after
        and m.get("policy") == "loc-rib"
        and m.get("bmp_log_type") in ("update", "withdraw")
        and "ip_prefix" in m
    ]


def _last_state(tgen, name, after=-1):
    "{prefix: the kind of its last Loc-RIB message} after seq after."
    state = {}
    for kind, prefix in _locrib(tgen, name, after):
        state[prefix] = kind
    return state


def _session(router, ip):
    """The `show bmp` line of the session to ip: {monsent, byteq,
    byteqkernel}, None while there is none."""
    for line in router.vtysh_cmd("show bmp").splitlines():
        f = line.split()
        # "<ip>:<port> <uptime> <MonSent> <MirrSent> <MirrLost> <ByteSent> <ByteQ> <ByteQKernel>"
        if len(f) >= 8 and f[0].rsplit(":", 1)[0] == ip:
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


def _ipv4_count(router):
    try:
        out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
    except ValueError:
        return None
    routes = out.get("routes") if isinstance(out, dict) else None
    return len(routes) if isinstance(routes, dict) else None


def _expect_at(tgen, name, prefix, kind, after):
    def check():
        return _last_state(tgen, name, after).get(prefix)

    _, got = topotest.run_and_expect(check, kind, count=60, wait=1)
    assert got == kind, "{}: the last Loc-RIB message of {} is {}, not {}".format(
        name, prefix, got, kind
    )


def test_bgp_convergence():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def established():
        try:
            out = json.loads(r1.vtysh_cmd("show bgp neighbor 192.168.0.2 json"))
        except ValueError:
            return None
        return out.get("192.168.0.2", {}).get("bgpState")

    _, got = topotest.run_and_expect(established, "Established", count=60, wait=1)
    assert got == "Established", "r1's neighbor r2 is {}".format(got)


def test_sessions_synced():
    "Both collectors get the dump of R1's IPv6 Loc-RIB."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _bmp_setup(tgen.gears["r1"])
    for name in ("bmpa", "bmpb"):
        _expect_at(tgen, name, FIRST, "update", -1)


def test_change_while_held():
    """bmpb is held inside R2's routes. X then Y are queued, X changes while
    the held session still stands before it: bmpb gets Y and X's last state."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    bmpb = tgen.gears["bmpb"]

    records = _records(tgen, "bmpa")
    mark_a = records[-1]["seq"] if records else -1
    records = _records(tgen, "bmpb")
    mark_b = records[-1]["seq"] if records else -1

    assert bmpb.hold(), "bmpb could not be held"
    try:
        _configure(
            r2,
            ["router bgp 65002", " address-family ipv4 unicast"]
            + [
                "  network 172.20.{}.{}/32".format(i // 256, i % 256)
                for i in range(NBURST)
            ]
            + [" exit-address-family", "exit"],
        )
        _, got = topotest.run_and_expect(
            lambda: _ipv4_count(r1), NBURST, count=120, wait=1
        )
        assert got == NBURST, "r1 has {} IPv4 routes, not {}".format(got, NBURST)

        seen = []

        def held():
            s = _session(r1, BMPB_IP)
            logger.info("bmpb session: %s" % s)
            if s is None or (s["byteq"] == 0 and s["byteqkernel"] == 0):
                seen.clear()
                return False
            seen.append(s["monsent"])
            return len(seen) >= 3 and seen[-1] == seen[-2] == seen[-3]

        _, ok = topotest.run_and_expect(held, True, count=60, wait=1)
        assert ok, "the session to bmpb does not stand still: {}".format(
            _session(r1, BMPB_IP)
        )
        held_at = seen[-1]

        def ipv6(line):
            _configure(
                r1,
                [
                    "router bgp 65001",
                    " address-family ipv6 unicast",
                    "  " + line,
                    " exit-address-family",
                    "exit",
                ],
            )

        ipv6("network " + X)
        _expect_at(tgen, "bmpa", X, "update", mark_a)
        ipv6("network " + Y)
        _expect_at(tgen, "bmpa", Y, "update", mark_a)
        ipv6("no network " + X)
        _expect_at(tgen, "bmpa", X, "withdraw", mark_a)

        s = _session(r1, BMPB_IP)
        assert (
            s is not None and s["monsent"] == held_at
        ), "the session to bmpb moved while held: {} after {}".format(s, held_at)
    finally:
        bmpb.release()

    _expect_at(tgen, "bmpb", Y, "update", mark_b)
    _expect_at(tgen, "bmpb", X, "withdraw", mark_b)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
