#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A neighbor of a classic bgpd that may not connect (passive) or whose
attempt fails makes its next attempt only after its connect timer or an
external event, never at once. r2 runs a classic bgpd, r1 only zebra: it
sends router advertisements on r1-eth0 and r1-eth2 and has no BGP, so
every connection to it is refused (RST).

r2's neighbors:
- r2-eth0, on an interface (r1's IPv6 link-local address), passive;
- 10.0.0.0, an address, passive;
- r2-eth2, on an interface, connects every second and is refused;
- 10.0.0.2, an address, connects every second and is refused: the clock.

Each attempt that fails, and each start of a passive neighbor, logs one
transition "<host> [FSM] TCP_connection_open_failed (Connect->Active)"
(debug bgp neighbor-events, bgp_event_update()). While the clock makes
five attempts, a passive neighbor makes none and r2-eth2 about five.

The passive address neighbor's next hop is not reported that way.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import Topogen
from neighbor_lib import classic, loads_ok, neighbor, wait_for

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic peer"),
]

PASSIVE_IF = "r2-eth0"
PASSIVE_ADDR = "10.0.0.0"
ACTIVE_IF = "r2-eth2"
CLOCK = "10.0.0.2"

# attempts of the clock to measure over
TICKS = 5

# bgp_event_update(): the transition of a failed attempt
FAILED = "%s [FSM] TCP_connection_open_failed (Connect->Active)"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with zebra alone and r2 with a classic bgpd, on three links."
    tgen = Topogen(
        {"s1": ("r1", "r2"), "s2": ("r1", "r2"), "s3": ("r1", "r2")},
        request.module.__name__,
    )
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config("frr-passive-wait.conf")
    tgen.gears["r2"].load_frr_config("frr-passive-wait.conf", extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def failed(router, host):
    "How many attempts of the neighbor host router's bgpd logged as failed."
    out = router.run(
        "grep -c -F -- '%s' %s/bgpd.log" % (FAILED % host, router.gearlogdir)
    )
    return int(out.strip() or 0)


def attempted(router, host):
    "A check: the neighbor host has made one attempt at least."

    def check():
        if failed(router, host) >= 1:
            return None
        return "%s: %s made no attempt" % (router.name, host)

    return check


def counts(router):
    "The failed attempts of r2's four neighbors."
    return {
        host: failed(router, host)
        for host in (PASSIVE_IF, PASSIVE_ADDR, ACTIVE_IF, CLOCK)
    }


def ticked(router, at):
    "A check: the clock made TICKS attempts more than at."

    def check():
        now = failed(router, CLOCK)
        if now >= at + TICKS:
            return None
        return "the clock made %d attempts" % (now - at)

    return check


def measure(router):
    """The attempts of each neighbor while the clock made TICKS attempts
    more, and how many the clock made."""
    before = counts(router)
    wait_for(ticked(router, before[CLOCK]), "the clock stopped")
    after = counts(router)
    return {host: after[host] - before[host] for host in before}


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)


def test_every_neighbor_makes_its_first_attempt(tgen):
    "The neighbors on an interface have learned r1's link-local address."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s interface remote-as external\n"
        " neighbor %s passive\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s passive\n"
        " neighbor %s interface remote-as external\n"
        " neighbor %s timers connect 1\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s timers connect 1\n"
        % (
            PASSIVE_IF,
            PASSIVE_IF,
            PASSIVE_ADDR,
            PASSIVE_ADDR,
            ACTIVE_IF,
            ACTIVE_IF,
            CLOCK,
            CLOCK,
        ),
    )
    for host in (PASSIVE_IF, PASSIVE_ADDR, ACTIVE_IF, CLOCK):
        wait_for(attempted(r2, host), "%s never started" % host, count=90)


def test_a_passive_neighbor_waits(tgen):
    "On an interface and on an address: no attempt, in Active."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    made = measure(r2)
    for host in (PASSIVE_IF, PASSIVE_ADDR):
        assert made[host] == 0, "%s made %d attempts while the clock made %d" % (
            host,
            made[host],
            made[CLOCK],
        )
        state = neighbor(r2, host).get("bgpState")
        assert state == "Active", "%s is %s" % (host, state)


def test_a_refused_neighbor_waits_for_its_timer(tgen):
    "r2-eth2 makes one attempt a second, as the clock."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    made = measure(r2)
    assert (
        made[ACTIVE_IF] <= made[CLOCK] + 2
    ), "%s made %d attempts while the clock made %d" % (
        ACTIVE_IF,
        made[ACTIVE_IF],
        made[CLOCK],
    )
