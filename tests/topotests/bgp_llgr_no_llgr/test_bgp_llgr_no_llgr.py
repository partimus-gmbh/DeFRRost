#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A route with the community no-llgr stays for the restart time of its neighbor
and not a moment of the long-lived time after it (RFC 9494, 4.2 and 4.3).

    s1 (speaker, AS 65002) --- r1 (AS 65001) --- r2 (AS 65003)

The speaker announces graceful restart and the long-lived one for every family.
With a restart time of 0 the long-lived time begins with the end of the session.
The speaker goes away without a NOTIFICATION, and r1 is asked for its routes: one
without a community, one with another community and one with no-llgr.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import bgp_feed, topotest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1 = "10.0.1.1"
SPEAKER = "10.0.1.2"
STALE_TIME = 300
NO_LLGR = (0xFFFF, 0x0007)
COMMUNITIES = {1: (), 2: ((65002, 1),), 3: (NO_LLGR,)}
MARKED = [1, 2]
TARGET = bgp_feed.route_target(65002, 1)


def attributes(number):
    return {"as_path": [65002], "communities": COMMUNITIES[number]}


def unicast(number):
    return bgp_feed.announce("10.20.%d.0/24" % number, SPEAKER, **attributes(number))


def unicast6(number):
    return bgp_feed.announce(
        "2001:db8:20:%d::/64" % number, "2001:db8:1::2", **attributes(number)
    )


def vpn(number):
    rd = bgp_feed.rd_as2(65002, number)
    prefix = "10.21.%d.0/24" % number
    return bgp_feed.announce(
        prefix, SPEAKER, 100 + number, rd, targets=(TARGET,), **attributes(number)
    )


def evpn(number):
    rd = bgp_feed.rd_as2(65002, number)
    prefix = "10.22.%d.0/24" % number
    return bgp_feed.announce_ip_prefix(
        prefix, SPEAKER, 200 + number, rd, targets=(TARGET,), **attributes(number)
    )


# the UPDATE of a route, and the command that shows this one alone
FAMILIES = {
    "ipv4-unicast": (unicast, "show bgp ipv4 unicast 10.20.{0}.0/24 json"),
    "ipv6-unicast": (unicast6, "show bgp ipv6 unicast 2001:db8:20:{0}::/64 json"),
    "ipv4-vpn": (vpn, "show bgp ipv4 vpn rd 65002:{0} 10.21.{0}.0/24 json"),
    "l2vpn-evpn": (evpn, "show bgp l2vpn evpn route rd 65002:{0} json"),
}

# r1 does not switch labels: the VPN route with the label of the speaker stays with it
HEARD = {name: ("r1", "r2") for name in FAMILIES}
HEARD["ipv4-vpn"] = ("r1",)


def build_topo(tgen):
    "The speaker, r1 and r2 in a row."
    switch = tgen.add_switch("sw1")
    switch.add_link(tgen.add_router("r1"))
    switch.add_link(tgen.add_host("s1", SPEAKER + "/24", "via " + R1))
    switch = tgen.add_switch("sw2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.add_router("r2"))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    for router in tgen.routers().values():
        config_loads_ok(router)


def teardown_module(_mod):
    get_topogen().stop_topology()


def paths_in(out):
    "The paths of a show command, however deep they are in its answer."
    if isinstance(out, list):
        return [path for entry in out for path in paths_in(entry)]
    if not isinstance(out, dict):
        return []
    if "valid" in out:
        return [out]
    return [path for entry in out.values() for path in paths_in(entry)]


def path(family, number, name="r1"):
    "The path that a router has of a route, None without one."
    show = FAMILIES[family][1].format(number)
    found = paths_in(get_topogen().gears[name].vtysh_cmd(show, isjson=True))
    assert len(found) < 2, found
    return found[0] if found else None


def is_marked(route):
    return "llgr-stale" in route.get("community", {}).get("string", "").split()


def state(family, name="r1"):
    "What a router has of the three routes: gone, there, stale or long-lived."
    out = {}
    for number in COMMUNITIES:
        route = path(family, number, name)
        if route is None:
            out[number] = "gone"
        elif is_marked(route):
            out[number] = "long-lived"
        else:
            out[number] = "stale" if route.get("stale") else "there"
    return out


def expect(have, want, count=60):
    def check():
        found = have()
        return None if found == want else "have %s, want %s" % (found, want)

    _, result = topotest.run_and_expect(check, None, count=count, wait=0.5)
    assert result is None, result


def session_is(state_name):
    def check():
        show = "show bgp neighbors %s json" % SPEAKER
        out = get_topogen().gears["r1"].vtysh_cmd(show, isjson=True)
        return (out[SPEAKER]["bgpState"] == "Established") == (state_name == "up")

    expect(check, True, 120)


@pytest.mark.parametrize("restart_time", [0, 5])
@pytest.mark.parametrize("family", list(FAMILIES))
def test_no_llgr(family, restart_time):
    """The route with no-llgr goes when the long-lived time begins, r2 hears of it. The
    others stay with the mark."""
    update = FAMILIES[family][0]
    speaker = bgp_feed.Feed(
        get_topogen().gears["s1"],
        SPEAKER,
        R1,
        65002,
        restart=(restart_time, STALE_TIME),
    )
    try:
        session_is("up")
        speaker.send(*[update(number) for number in COMMUNITIES])
        for name in HEARD[family]:
            expect(lambda r=name: state(family, r), dict.fromkeys(COMMUNITIES, "there"))
    finally:
        speaker.stop()
    session_is("down")
    if restart_time:
        expect(lambda: state(family), dict.fromkeys(COMMUNITIES, "stale"), 4)
    want = {n: "long-lived" if n in MARKED else "gone" for n in COMMUNITIES}
    for name in HEARD[family]:
        expect(lambda r=name: state(family, r), want)
    topotest.sleep(2, "the route that is gone stays away, the others stay")
    assert state(family) == want


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
