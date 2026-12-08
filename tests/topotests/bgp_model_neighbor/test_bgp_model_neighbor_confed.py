#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The AS r1 presents in its OPEN under a confederation, the same after an
edit of remote-as and after a restart of bgpd.

r1 (model, AS 65001) is a member of the confederation 64500 with the
other member 65003.

- r2 (classic, AS 65002, outside the confederation) expects r1 as 64500.
  r1 gives r2 by its number, through the peer-group G. r2 refuses an OPEN
  with another AS, so an Established session at r2 shows that r1 sent
  64500. r2 receives r3's route with 64500 in front, no confederation
  segment.
- r3 (classic, AS 65003, the other member) has r1 as `external`. r1 gives
  r3 first by its number, then as `external`: r3 must see r1 as 65001, a
  confederation-external link, and r2's route with r1's member AS in a
  confederation segment. An AS not known before the OPEN is sent the
  member AS, a number outside the confederation the identifier.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from identity_lib import path_has
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    R3,
    backend,
    classic,
    commit,
    established,
    loads_ok,
    neighbor,
    restart_bgpd,
    session,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CONFEDERATION = 64500
R2_ROUTE = "10.2.0.0/24"
R3_ROUTE = "10.3.0.0/24"
# r2's route at r3: r1's member AS in a confederation segment, then r2
R2_PATH_AT_R3 = "(65001) 65002"
# r3's route at r2: the confederation segment gone, the identifier in front
R3_PATH_AT_R2 = "%s" % CONFEDERATION


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def classic_router(router, local_as, r1_as, route, extra=""):
    """router's classic instance with r1 as neighbor in AS r1_as, which it
    tries every second, announcing route, plus the lines of extra."""
    classic(
        router,
        "router bgp %s\n"
        " no bgp ebgp-requires-policy\n"
        " no bgp network import-check\n%s"
        " neighbor %s remote-as %s\n"
        " neighbor %s timers connect 1\n"
        " address-family ipv4 unicast\n"
        "  network %s\n"
        " exit-address-family\n" % (local_as, extra, R1, r1_as, R1, route),
    )


def opened_as(router, address, asn, link):
    """A check: router's session to address is Established, the other end
    opened it with asn, and router shows the link as link
    (nbrConfedExternalLink, nbrConfedInternalLink and so on) and no
    other."""
    links = (
        "nbrConfedExternalLink",
        "nbrConfedInternalLink",
        "nbrExternalLink",
        "nbrInternalLink",
    )

    def check():
        got = neighbor(router, address)
        if not got:
            return "%s: no neighbor %s" % (router.name, address)
        shown = [key for key in links if got.get(key)]
        if (
            got.get("bgpState") == "Established"
            and got.get("remoteAs") == asn
            and shown == [link]
        ):
            return None
        return "%s: the session to %s is %s, AS %s, links %s, not AS %s, %s" % (
            router.name,
            address,
            got.get("bgpState"),
            got.get("remoteAs"),
            shown,
            asn,
            link,
        )

    return check


def came_back(router, before):
    """A check: router's session to r1 is Established again, a later one
    than the session of before (session())."""

    def check():
        got = neighbor(router, R1)
        now = session(router, R1)
        if got.get("bgpState") != "Established":
            return "%s: the session to r1 is %s" % (router.name, got.get("bgpState"))
        if now["connections"] <= before["connections"]:
            return "%s: still the session of before: %s" % (router.name, now)
        return None

    return check


def seen(tgen):
    """r2 sees r1 as the identifier, r3 sees it as the member AS on a
    confederation-external link and r1 sees r3 alike, and each of r2 and
    r3 has the other's route with the path the confederation gives it."""
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    wait_for(
        opened_as(r2, R1, CONFEDERATION, "nbrExternalLink"),
        "r2 (outside the confederation) did not see r1 as its identifier",
    )
    wait_for(
        opened_as(r3, R1, 65001, "nbrConfedExternalLink"),
        "r3 (a member) did not see r1 as its member AS",
    )
    wait_for(
        opened_as(r1, R3, 65003, "nbrConfedExternalLink"),
        "r1 did not see r3 as a member AS",
    )
    wait_for(
        path_has(r3, R2_ROUTE, "aspath", R2_PATH_AT_R3),
        "r3 did not get r2's route with r1's confederation segment",
    )
    wait_for(
        path_has(r2, R3_ROUTE, "aspath", R3_PATH_AT_R2),
        "r2 did not get r3's route behind the identifier",
    )


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_numbers_under_the_confederation(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    classic_router(r2, 65002, CONFEDERATION, R2_ROUTE)
    classic_router(
        r3,
        65003,
        "external",
        R3_ROUTE,
        extra=" bgp confederation identifier %s\n"
        " bgp confederation peers 65001\n" % CONFEDERATION,
    )
    tree = dict(INSTANCE)
    tree["confederation"] = {"identifier": CONFEDERATION, "member-as": [65003]}
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["peer-group"] = [{"name": "G", "remote-as": 65002}]
    tree["neighbor"] = [
        {"address": R2, "peer-group": "G"},
        {"address": R3, "remote-as": 65003},
    ]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 (outside the confederation) never reached r1")
    wait_for(established(r3, R1), "r3 (the other member) never reached r1")
    seen(tgen)


def test_external_member_after_the_edit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    before3 = session(r3, R1)
    commit(r1, {"neighbor": [{"address": R3, "remote-as": "external"}]})
    wait_for(came_back(r3, before3), "r3 did not take r1's OPEN after the edit")
    seen(tgen)


def test_external_member_after_a_restart(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    restart_bgpd(r1, peers=((r2, R1), (r3, R1)))
    wait_for(came_back(r2, before2), "r2 did not take r1's OPEN after the restart")
    wait_for(came_back(r3, before3), "r3 did not take r1's OPEN after the restart")
    seen(tgen)
