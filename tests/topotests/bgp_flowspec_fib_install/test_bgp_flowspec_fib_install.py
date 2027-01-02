#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
advertise-after-fib-install holds back the routes that zebra installs. A
flowspec rule is no route of zebra: r1 advertises it with every state of the
setting.

    s1 (speaker) --- r1 --- r2

zebra on r1 installs the routes of 10.8.0.0/16 alone. A route it refuses
shows whether the setting is on.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import bgp_feed, topotest
from lib.mgmt_edit import config_loads_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
]

R1 = "10.0.1.1"
SPEAKER = "10.0.1.2"
LEAF = "advertise-after-fib-install"
INSTANCE = vrf_xpath("default") + "/frr-bgp:bgp/"
ALL = "/frr-bgp:bgp/all-instances/"

# name: the leaf of the instance, that of all-instances, whether it is on
STATES = {
    "unset": (None, None, False),
    "off": (False, None, False),
    "on": (True, None, True),
    "on-for-all": (None, True, True),
    "off-against-all": (False, True, False),
    "on-against-all": (True, False, True),
}


def build_topo(tgen):
    "The speaker, r1 and r2 in a row."
    switch = tgen.add_switch("sw1")
    switch.add_link(tgen.add_router("r1"))
    switch.add_link(tgen.add_host("s1", SPEAKER + "/24", "via " + R1))
    switch = tgen.add_switch("sw2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.add_router("r2"))


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    for router in tgen.routers().values():
        config_loads_ok(router)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module", name="setting", params=list(STATES))
def fixture_setting(tgen, request):
    """Each state of the setting on r1, with a session of the speaker: the
    feed, and whether the setting is on. A change of it resets the sessions."""
    instance, for_all, is_on = STATES[request.param]
    edits = [
        ("remove", path + LEAF, None)
        if value is None
        else ("merge", path + LEAF, {"frr-bgp:" + LEAF: value})
        for path, value in ((INSTANCE, instance), (ALL, for_all))
    ]
    edits_ok(tgen.gears["r1"], edits)
    feed = bgp_feed.Feed(tgen.gears["s1"], SPEAKER, R1, 65002)
    expect(check_sessions, tgen.gears["r1"], count=120)
    yield feed, is_on
    feed.stop()
    expect(check_session_down, tgen.gears["r1"])


def expect(check, *args, count=60):
    "Run check(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: check(*args), None, count=count, wait=1)
    assert result is None, result


def check_sessions(router):
    "Both sessions are up."
    out = router.vtysh_cmd("show bgp ipv4 unicast summary json", isjson=True)
    up = {"state": "Established"}
    return topotest.json_cmp(out, {"peers": {SPEAKER: up, "10.0.2.2": up}})


def check_session_down(router):
    "The session of the speaker is down."
    out = router.vtysh_cmd("show bgp ipv4 unicast summary json", isjson=True)
    state = out["peers"][SPEAKER]["state"]
    return "the speaker is %s" % state if state == "Established" else None


def rules(router, family):
    """The rules of the family, one at most in a test: destination and
    actions. The command prints an array for each."""
    out = router.vtysh_cmd("show bgp %s flowspec detail json" % family, isjson=True)
    if not out:
        return None
    return out[0]["to"], out[1]["ecomlist"]


def check_rule(router, family, want):
    "The rule of router is want, None for no rule."
    got = rules(router, family)
    return None if got == want else "%s has the rule %s" % (router.name, got)


def has_route(router, safi, prefix):
    "Whether router has a path for prefix."
    out = router.vtysh_cmd("show bgp ipv4 %s %s json" % (safi, prefix), isjson=True)
    return bool(out.get("paths"))


def check_route(router, safi, prefix, want=True):
    "Whether router has a path for prefix is want."
    got = has_route(router, safi, prefix)
    return None if got == want else "%s, %s %s: %s" % (router.name, safi, prefix, got)


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_flowspec_rule_is_advertised(tgen, setting, family):
    "A rule comes, changes and goes: r2 follows with every state."
    feed, _ = setting
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    prefix = {"ipv4": "10.9.0.0/24", "ipv6": "2001:db8:9::/48"}[family]
    shown = {"ipv4": prefix, "ipv6": prefix + "/off 0"}[family]
    for rate in (1000, 2000):
        want = (shown, "FS:rate %d.000000" % rate)
        feed.send(bgp_feed.announce_flow(prefix, rate, as_path=[65002]))
        expect(check_rule, r1, family, want)
        expect(check_rule, r2, family, want, count=20)
    feed.send(bgp_feed.withdraw_flow(prefix))
    expect(check_rule, r2, family, None)
    expect(check_rule, r1, family, None)


def test_route_waits_for_its_installation(tgen, setting):
    """A route that zebra installs is advertised with every state, a unicast
    route that it refuses only with the setting off. zebra answers for a route
    of the multicast SAFI too."""
    feed, is_on = setting
    r2 = tgen.gears["r2"]
    installed, refused = "10.8.1.0/24", "10.7.1.0/24"
    feed.send(
        bgp_feed.announce(refused, SPEAKER, as_path=[65002]),
        bgp_feed.announce(installed, SPEAKER, as_path=[65002]),
        bgp_feed.announce_multicast(installed, SPEAKER, as_path=[65002]),
    )
    expect(check_route, r2, "unicast", installed)
    expect(check_route, r2, "multicast", installed)
    expect(check_route, r2, "unicast", refused, not is_on)
    feed.send(
        bgp_feed.withdraw(refused),
        bgp_feed.withdraw(installed),
        bgp_feed.withdraw_multicast(installed),
    )
    for safi, prefix in (
        ("unicast", refused),
        ("unicast", installed),
        ("multicast", installed),
    ):
        expect(check_route, r2, safi, prefix, False)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
