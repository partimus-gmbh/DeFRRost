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

An edit of the confederation resets each Established session whose OPEN
would differ, and it comes back with the AS of the edit, seen at r2:
- r2 in the AS of the identifier (internal at both ends, auto at r2): a
  new identifier makes it external, r2 sees r1 as the new identifier.
- r2 (auto at r2) added to the members: r2 sees r1 as its member AS, and
  removed again, as the identifier.

r2 and r3 in r1's member AS, internal at r1, r3 its route-reflector-client:
internal is internal before the OPEN, so r1 takes the flag and reflects
r2's route to r3.

r3 given as auto is a member as with external. r2, outside, given as
external or auto is refused at its OPEN (Bad Peer AS): it is sent the
member AS, and r1's paths to it start with the identifier.

A remote-as edit acts on a live session only where the session would
not be accepted as it is: r3's from 65003 to `external` keeps the AS r1
sends and the kind, so its session stays. r2's group from 65002 to
`external` would make r1 send its member AS instead of the identifier:
r2's session ends (r2 refuses r1 then), and comes back with 65002.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from identity_lib import path_from, path_has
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
    log_length,
    log_since,
    neighbor,
    remove,
    restart_bgpd,
    session,
    start,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CONFEDERATION = 64500
# the identifier r1 is given by an edit
NEW_IDENTIFIER = 64510
# what r1 sends a neighbor outside the confederation given without a number
BAD_PEER_AS = "OPEN Message Error/Bad Peer AS"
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


def opened_with(router, address, asn):
    """A check: router's session to address is Established and the other
    end opened it with asn."""

    def check():
        got = neighbor(router, address)
        if not got:
            return "%s: no neighbor %s" % (router.name, address)
        if got.get("bgpState") == "Established" and got.get("remoteAs") == asn:
            return None
        return "%s: the session to %s is %s, AS %s, not AS %s" % (
            router.name,
            address,
            got.get("bgpState"),
            got.get("remoteAs"),
            asn,
        )

    return check


def r2_restored(tgen, r2_as):
    """r2's instance of AS r2_as replaced by its first one (AS 65002 with r1
    by the identifier), r1's group G back to 65002, and every session and
    path as the first test left them."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"peer-group": [{"name": "G", "remote-as": 65002}]})
    classic(r2, "no router bgp %s\n" % r2_as)
    classic_router(r2, 65002, CONFEDERATION, R2_ROUTE)
    seen(tgen)


def r3_restored(tgen, r3_as):
    """r3's instance of AS r3_as replaced by its first one (AS 65003, a
    member, with r1 as external), r1's r3 back to external, and every
    session and path as the tests before left them."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    commit(r1, {"neighbor": [{"address": R3, "remote-as": "external"}]})
    classic(r3, "no router bgp %s\n" % r3_as)
    classic_router(
        r3,
        65003,
        "external",
        R3_ROUTE,
        extra=" bgp confederation identifier %s\n"
        " bgp confederation peers 65001\n" % CONFEDERATION,
    )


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


def left(router, before):
    """A check: router's session to r1 of before (session()) ended with a
    NOTIFICATION from r1."""

    def check():
        now = session(router, R1)
        if now["notes"] <= before["notes"]:
            return "%s: no NOTIFICATION from r1 since %s" % (router.name, before)
        return None

    return check


def test_external_member_after_the_edit(tgen):
    """The same AS in r1's OPEN and the same kind: no NOTIFICATION, the
    uptime at r3 goes on."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    before3 = session(r3, R1)
    commit(r1, {"neighbor": [{"address": R3, "remote-as": "external"}]})
    wait_for(stays_up(r3, R1, before3), "the edit touched r3's session")
    seen(tgen)


def test_external_outside_ends_the_session(tgen):
    """r2's AS fits external, but r1 would open with its member AS."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    commit(r1, {"peer-group": [{"name": "G", "remote-as": "external"}]})
    wait_for(left(r2, before2), "the edit did not end r2's session")
    commit(r1, {"peer-group": [{"name": "G", "remote-as": 65002}]})
    wait_for(came_back(r2, before2), "r2 did not come back with 65002")
    wait_for(stays_up(r3, R1, before3), "the edits of G touched r3's session")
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


def test_identifier_edit_resets_a_neighbor_at_the_identifier(tgen):
    """r2 in the AS of the identifier is an internal neighbor of r1. A new
    identifier makes it external: r1 resets the session and opens it with
    the new identifier, in front of the paths it sends."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(r2, "no router bgp 65002\n")
    classic_router(r2, CONFEDERATION, "auto", R2_ROUTE)
    commit(r1, {"peer-group": [{"name": "G", "remote-as": CONFEDERATION}]})
    wait_for(
        opened_as(r2, R1, CONFEDERATION, "nbrInternalLink"),
        "r2 did not see r1 in the AS of the identifier",
    )
    before = session(r2, R1)
    commit(r1, {"confederation": {"identifier": NEW_IDENTIFIER}})
    wait_for(came_back(r2, before), "r1 kept the session of the old identifier")
    wait_for(
        opened_as(r2, R1, NEW_IDENTIFIER, "nbrExternalLink"),
        "r2 did not see r1 as the new identifier",
    )
    wait_for(
        path_has(r2, R3_ROUTE, "aspath", "%s" % NEW_IDENTIFIER),
        "r2 did not get r3's route behind the new identifier",
    )
    commit(r1, {"confederation": {"identifier": CONFEDERATION}})
    r2_restored(tgen, CONFEDERATION)


def test_member_list_edit_resets_the_neighbor_of_the_member(tgen):
    """r2 (65002, auto toward r1) by its number at r1 is outside the
    confederation and sees r1 as the identifier. 65002 added to r1's
    members makes it a member: r1 resets the session and opens it with its
    member AS. With r2 a member too, r3's route reaches r2 in a
    confederation segment. 65002 removed again (r2 out of the
    confederation first), r2 sees the identifier again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    member = " bgp confederation identifier %s\n bgp confederation peers 65001\n" % (
        CONFEDERATION
    )
    classic(r2, "router bgp 65002\n neighbor %s remote-as auto\n" % R1)
    wait_for(
        opened_with(r2, R1, CONFEDERATION),
        "r2 did not see r1 as the identifier",
    )
    wait_for(
        path_has(r2, R3_ROUTE, "aspath", "%s" % CONFEDERATION),
        "r2 did not get r3's route behind the identifier",
    )
    before = session(r2, R1)
    commit(r1, {"confederation": {"member-as": [65002]}})
    wait_for(came_back(r2, before), "r1 kept the session to a new member")
    wait_for(opened_with(r2, R1, 65001), "r2 did not see r1 as its member AS")
    classic(r2, "router bgp 65002\n" + member)
    wait_for(
        opened_as(r2, R1, 65001, "nbrConfedExternalLink"),
        "r2, a member too, did not see r1 as a member AS",
    )
    wait_for(
        path_has(r2, R3_ROUTE, "aspath", "(65001 65003)"),
        "r2 did not get r3's route in a confederation segment",
    )
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp confederation peers 65001\n"
        " no bgp confederation identifier %s\n" % CONFEDERATION,
    )
    wait_for(opened_with(r2, R1, 65001), "r2 out of the confederation lost r1")
    before = session(r2, R1)
    remove(r1, "/confederation/member-as[.='65002']")
    wait_for(came_back(r2, before), "r1 kept the session to a removed member")
    wait_for(
        opened_with(r2, R1, CONFEDERATION),
        "r2 did not see r1 as the identifier again",
    )
    wait_for(
        path_has(r2, R3_ROUTE, "aspath", "%s" % CONFEDERATION),
        "r2 did not get r3's route behind the identifier again",
    )
    r2_restored(tgen, 65002)


def test_internal_reflector_client_in_the_confederation(tgen):
    """r2 and r3 in r1's member AS, both internal at r1 and r3 a
    route-reflector-client: r1 takes the flag before the OPEN, and r2's
    route (from a non-client) reaches r3."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    classic(r2, "no router bgp 65002\n")
    classic(r3, "no router bgp 65003\n")
    classic_router(r2, 65001, 65001, R2_ROUTE)
    classic_router(r3, 65001, 65001, R3_ROUTE)
    commit(
        r1,
        {
            "peer-group": [{"name": "G", "remote-as": "internal"}],
            "neighbor": [
                {
                    "address": R3,
                    "remote-as": "internal",
                    "address-family": {
                        "ipv4-unicast": {"route-reflector-client": True}
                    },
                }
            ],
        },
    )
    wait_for(
        opened_as(r2, R1, 65001, "nbrInternalLink"),
        "r2 did not see r1 as an internal neighbor",
    )
    wait_for(
        opened_as(r3, R1, 65001, "nbrInternalLink"),
        "r3 did not see r1 as an internal neighbor",
    )

    def reflected():
        if path_from(r3, R2_ROUTE, R1):
            return None
        return "r3 has no %s from r1" % R2_ROUTE

    wait_for(reflected, "r1 did not reflect r2's route to its client r3")
    remove(
        r1,
        "/neighbor[address='%s']/address-family/ipv4-unicast/route-reflector-client"
        % R3,
    )
    r3_restored(tgen, 65001)
    r2_restored(tgen, 65001)


def test_auto_member(tgen):
    """r3, a member, given as auto: the live session is one auto accepts,
    so it stays. A new session under auto: r1 sends the member AS, as for
    external, and the OPEN makes it a member session. Back to external
    the session stays again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    before3 = session(r3, R1)
    commit(r1, {"neighbor": [{"address": R3, "remote-as": "auto"}]})
    wait_for(stays_up(r3, R1, before3), "the change to auto touched r3's session")
    seen(tgen)
    before3 = session(r3, R1)
    r3.vtysh_cmd("clear bgp %s" % R1)
    wait_for(came_back(r3, before3), "r3 did not take r1's OPEN as auto")
    seen(tgen)
    before3 = session(r3, R1)
    commit(r1, {"neighbor": [{"address": R3, "remote-as": "external"}]})
    wait_for(stays_up(r3, R1, before3), "the change to external touched r3's session")
    seen(tgen)


def refused_outside(router, before):
    """A check: router's session to r1 is down, router received a
    NOTIFICATION more than at before (session()), and the last one is Bad
    Peer AS."""

    def check():
        got = neighbor(router, R1)
        if not got:
            return "%s: no neighbor %s" % (router.name, R1)
        now = session(router, R1)
        if (
            got.get("bgpState") != "Established"
            and now["notes"] > before["notes"]
            and got.get("lastNotificationReason") == BAD_PEER_AS
        ):
            return None
        return "%s: the session to r1 is %s, last NOTIFICATION %r, %s -> %s" % (
            router.name,
            got.get("bgpState"),
            got.get("lastNotificationReason"),
            before,
            now,
        )

    return check


def test_an_outside_neighbor_without_a_number_is_refused(tgen):
    """r2 (65002) is outside the confederation. Given at r1 as external or
    auto it is sent the member AS: r1 refuses its OPEN (Bad Peer AS) and
    logs that it must be given by its number. r2 takes any AS of r1."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(r2, "router bgp 65002\n neighbor %s remote-as external\n" % R1)
    wait_for(opened_with(r2, R1, CONFEDERATION), "r2 did not see r1 as the identifier")
    for form in ("external", "auto"):
        before = session(r2, R1)
        at = log_length(r1)
        commit(r1, {"peer-group": [{"name": "G", "remote-as": form}]})
        wait_for(refused_outside(r2, before), "r1 took r2 given as %s" % form)

        def logged():
            for line in log_since(r1, at):
                if R2 in line and "outside the confederation" in line:
                    return None
            return "r1 logged no refusal of %s" % R2

        wait_for(logged, "r1's log for r2 given as %s" % form)
        got = neighbor(r1, R2)
        assert got, "r1 has no neighbor %s" % R2
        assert got.get("bgpState") != "Established", got.get("bgpState")
        commit(r1, {"peer-group": [{"name": "G", "remote-as": 65002}]})
        wait_for(
            opened_with(r2, R1, CONFEDERATION),
            "r2 did not come back by its number after %s" % form,
        )
    r2_restored(tgen, 65002)
