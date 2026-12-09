#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
enforce-first-as after `bgp enforce-first-as` changed: a peer keeps what
it holds, the running configuration gives it the same again after a
restart of bgpd, and a member holds what its group holds. The table:
bgpd/bgpd.h, peer_default_flag_line().

r2, r3 and r4 are route servers for r1 (route-server-client): their
routes reach r1 without their AS, which a peer that enforces the first AS
refuses. Each case makes r1's peers on both sides of a change of the
instance's default, then each of r2 to r4 originates a new route (a
fresh path after the change) and r1 takes it or refuses it (and logs
why); after write memory and a restart of r1's bgpd the new sessions
bring the same routes again, with the same result.

- default on, then off: r2 in no group and r3 of group G, both made
  under on, still enforce; r4, made under off and then a member of G,
  enforces as G does.
- default off, then on: the same made under off do not enforce, nor r4,
  made under on into G.

A member made under the other default than its
group held the opposite of its group (the copy of the group's flags
inverted it).
"""

import json
import os
import sys

import pytest
from lib.mgmt_edit import config

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from peer_defaults_lib import (
    R1,
    R2,
    R3,
    address,
    loads_ok,
    neighbor,
    running_lines,
    start,
    wait_for,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: classic text at run time; caps and enforce_replay check classic running-config text"
    ),
]

ROUTERS = ["r1", "r2", "r3", "r4"]
OBSERVERS = ["r2", "r3", "r4"]
R4 = address("r4")

# each case: the default first, the default last, whether r2 to r4 enforce,
# the lines r1 prints of enforce-first-as
CASES = {
    "on-then-off": (
        "bgp enforce-first-as",
        "no bgp enforce-first-as",
        True,
        {
            "neighbor %s enforce-first-as" % R2,
            "neighbor G enforce-first-as",
        },
    ),
    "off-then-on": (
        "no bgp enforce-first-as",
        "bgp enforce-first-as",
        False,
        {
            "no neighbor %s enforce-first-as" % R2,
            "no neighbor G enforce-first-as",
        },
    ),
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ROUTERS)
    yield tgen
    tgen.stop_topology()


def prefix(case, name):
    "The route name originates in case."
    return "10.%d.%d.0/24" % (list(CASES).index(case) + 1, int(name[1:]))


def has_route(router, route):
    "Whether router's IPv4 unicast table holds route."
    reply = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % route))
    return bool(reply.get("paths"))


def log_length(router):
    "The length of router's bgpd log, to read what comes after."
    return len(router.run("cat %s/bgpd.log" % router.gearlogdir))


def refused_since(r1, at, name):
    """Whether r1 logged since at that it refused a path of name for its
    first AS (bgp_attr_aspath_check(), bgpd/bgp_attr.c)."""
    text = r1.run("cat %s/bgpd.log" % r1.gearlogdir)[at:]
    return "%s incorrect first AS" % address(name) in text


def sessions(tgen):
    """A check: r1 is in a session with each observer. r1's peers are new
    (made anew or after a restart): a session is a new one."""
    r1 = tgen.gears["r1"]

    def check():
        for name in OBSERVERS:
            got = neighbor(r1, address(name)).get("bgpState")
            if got != "Established":
                return "r1's session to %s is %s" % (name, got)
        return None

    return check


def outcome(tgen, case, enforce, at):
    """A check: r1 refused each observer's route of case for its first AS
    (logged since at) where it enforces, took it where not."""
    r1 = tgen.gears["r1"]

    def check():
        for name in OBSERVERS:
            route = prefix(case, name)
            if enforce and not refused_since(r1, at, name):
                return "r1 refused no path of %s" % name
            if has_route(r1, route) != (not enforce):
                return "%s: r1 %s %s" % (
                    name,
                    "took" if has_route(r1, route) else "has no",
                    route,
                )
        return None

    return check


def enforce_lines(r1):
    "r1's running lines of neighbors and groups for enforce-first-as, stripped."
    return {
        text.strip()
        for text in running_lines(r1)
        if "neighbor" in text and text.strip().endswith(" enforce-first-as")
    }


def displayed(tgen, enforce):
    "r1's display of each observer says what the parser does."
    r1 = tgen.gears["r1"]
    for name in OBSERVERS:
        assert neighbor(r1, address(name))["enforceFirstAs"] is enforce, name


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen, ROUTERS)


def test_the_route_servers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in OBSERVERS:
        config(
            tgen.gears[name],
            "configure terminal\nrouter bgp %d\n"
            " no bgp ebgp-requires-policy\n"
            " no bgp network import-check\n"
            " neighbor %s remote-as 65001\n"
            " neighbor %s timers connect 1\n"
            " address-family ipv4 unicast\n"
            "  neighbor %s route-server-client\n" % (65000 + int(name[1:]), R1, R1, R1),
        )


@pytest.mark.parametrize("case", list(CASES))
def test_a_change_of_the_default(tgen, case):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    first, last, enforce, lines = CASES[case]
    at = log_length(r1)
    if "router bgp 65001" in running_lines(r1):
        config(r1, "configure terminal\nno router bgp 65001\n")
    config(
        r1,
        "configure terminal\nrouter bgp 65001\n"
        " no bgp ebgp-requires-policy\n"
        " %s\n"
        " neighbor %s remote-as 65002\n"
        " neighbor %s timers connect 1\n"
        " neighbor G peer-group\n"
        " neighbor G remote-as external\n"
        " neighbor G timers connect 1\n"
        " neighbor %s peer-group G\n"
        " %s\n"
        " neighbor %s peer-group G\n" % (first, R2, R2, R3, last, R4),
    )
    wait_for(sessions(tgen), "r1 found no sessions")
    for name in OBSERVERS:
        config(
            tgen.gears[name],
            "configure terminal\nrouter bgp %d\n"
            " address-family ipv4 unicast\n"
            "  network %s\n" % (65000 + int(name[1:]), prefix(case, name)),
        )
    wait_for(outcome(tgen, case, enforce, at), "r1 did not treat the new routes as due")
    displayed(tgen, enforce)
    assert enforce_lines(r1) == lines

    at = log_length(r1)
    assert "[OK]" in r1.vtysh_cmd("write memory")
    r1.net.killRouterDaemons(["bgpd"])
    r1.net.startRouterDaemons(["bgpd"])
    loads_ok(tgen, ["r1"])
    wait_for(sessions(tgen), "r1 found no sessions after the restart")
    wait_for(
        outcome(tgen, case, enforce, at),
        "r1 did not treat them as due after the restart",
    )
    displayed(tgen, enforce)
    assert enforce_lines(r1) == lines
