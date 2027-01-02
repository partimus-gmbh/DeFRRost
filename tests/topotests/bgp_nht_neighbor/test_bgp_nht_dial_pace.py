#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
When r1 dials a neighbor whose address is reachable again, with the routers of
test_bgp_nht_neighbor. The neighbor is the loopback of r2, which r1 reaches by a
kernel route or not at all. r2 refuses the connection as long as a case wants it
to, and counts what it refuses: each SYN is one dial of r1.

- The time between two dials (timers/connect-retry) doubles while there is no
  route, with connect-retry-backoff unset (the profile traditional) and true. With
  the route it starts anew, as without the backoff.
- A route that flaps is no reason for a dial each time: r1 dials once in each
  connect-retry time.
- A dial that is due while there is no route is not made and does not count: r1
  dials as soon as the route is there.
"""

import os
import sys
import time
from contextlib import contextmanager
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
import test_bgp_nht_neighbor as base
from lib import topotest
from lib.topogen import get_topogen

pytestmark = [pytest.mark.bgpd]

RULE = "INPUT -p tcp -d %s --dport 179 --syn -j REJECT --reject-with tcp-reset" % (
    base.R2_LOOPBACK
)


def setup_module(mod):
    base.setup_module(mod)


def teardown_module(mod):
    base.teardown_module(mod)


@pytest.fixture(name="r1")
def fixture_r1():
    tgen = get_topogen()
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)
    return tgen.gears["r1"]


@contextmanager
def refused():
    "r2 refuses connections to its loopback. Yields a function that ends it."
    r2 = get_topogen().gears["r2"]
    r2.cmd_raises("iptables -A " + RULE)
    ended = []

    def end():
        if not ended:
            r2.cmd_raises("iptables -D " + RULE)
            ended.append(True)

    try:
        yield end
    finally:
        end()


def dials():
    "How many connections r2 has refused."
    out = get_topogen().gears["r2"].cmd_raises("iptables -nvxL INPUT")
    return sum(int(line.split()[0]) for line in out.splitlines() if "REJECT" in line)


def dials_within(count, seconds):
    "The seconds until r2 has refused count connections, at most the given ones."
    begin = time.monotonic()
    while True:
        got, took = dials(), time.monotonic() - begin
        if got >= count:
            return took
        assert took < seconds, "%d dials in %.1f s, not %d" % (got, took, count)
        topotest.sleep(0.2, "until r1 dials")


def route(r1, present):
    r1.cmd_raises(
        "ip route %s %s via %s"
        % ("replace" if present else "del", base.LOOPBACK_ROUTE, base.R2)
    )


def grown(r1, seconds):
    got = base.shown(r1, base.R2_LOOPBACK).get("connectRetryTimer")
    if got is not None and got >= seconds:
        return None
    return "the connect retry time is %s s" % got


@pytest.mark.parametrize("backoff", (None, True, False))
def test_the_time_between_dials_starts_anew(r1, backoff):
    timers = {"connect-retry": 2}
    if backoff is not None:
        timers["connect-retry-backoff"] = backoff
    leaves = {"ebgp-multihop": 5, "timers": timers}
    with refused() as accept, base.neighbor(r1, base.R2_LOOPBACK, leaves):
        if backoff is not False:
            base.expect(partial(grown, r1, 16))
        else:
            topotest.sleep(10, "the time stays as it is")
            assert grown(r1, 3) is not None, "the time has grown"
        assert dials() == 0, "r1 dials without a route"
        route(r1, True)
        try:
            dials_within(1, 2)
            # 2 s behind it, and some for the timer's own play
            dials_within(2, 5)
            accept()
            base.expect(partial(base.session, r1, base.R2_LOOPBACK), count=20)
        finally:
            route(r1, False)


def test_a_route_that_flaps(r1):
    leaves = {"ebgp-multihop": 5, "timers": {"connect-retry": 8}}
    with refused() as accept, base.neighbor(r1, base.R2_LOOPBACK, leaves):
        begin = time.monotonic()
        for _ in range(15):
            route(r1, True)
            topotest.sleep(0.5, "the route is there")
            route(r1, False)
            topotest.sleep(0.5, "the route is not there")
        took = time.monotonic() - begin
        got = dials()
        assert got >= 1, "r1 has not dialled at all"
        assert got <= 1 + took / 8, "%d dials in %.1f s" % (got, took)
        route(r1, True)
        try:
            dials_within(got + 1, 10)
            accept()
            base.expect(partial(base.session, r1, base.R2_LOOPBACK), count=30)
        finally:
            route(r1, False)


def test_a_dial_that_is_due_without_a_route(r1):
    leaves = {"ebgp-multihop": 5, "timers": {"connect-retry": 8}}
    with refused() as accept, base.neighbor(r1, base.R2_LOOPBACK, leaves):
        route(r1, True)
        dials_within(1, 10)
        for present in (False, True, False):
            topotest.sleep(0.5, "the next dial is due in 8 s")
            route(r1, present)
        topotest.sleep(9, "the dial is due without a route")
        assert dials() == 1, "r1 has dialled without a route"
        route(r1, True)
        try:
            dials_within(2, 2)
            accept()
            base.expect(partial(base.session, r1, base.R2_LOOPBACK), count=30)
        finally:
            route(r1, False)


def test_memory_leaks():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
