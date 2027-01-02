#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The neighbors of a view in a model bgpd, seen at the other
router. r1 (bgpd --model) runs the base instance (AS 65001) with the
neighbor r3 and the view v1 (AS 65010) with the neighbor r2; r2 and r3
peer with r1 by remote-as external, so the AS each sees tells
which of r1's instances talks to it. r2 announces 10.2.0.0/24, r3
10.3.0.0/24.

- The view's neighbor made: r2 talks to AS 65010, r1's view table has
  r2's route and the base table has not. The base neighbor beside it at
  another address: r3 talks to AS 65001, each instance has its own
  session and its own routes, and zebra has none of the view's. r3 at its IPv6 address in the view too:
  the view hands r2's route to r3 and r3's to r2, with its AS in front.
- Changed (disabled with a text, enabled again), removed and made again:
  r2 is told once each time, with the reason and text; r3's session
  stays.
- The layers of a view resolve in the view: its neighbor-defaults
  admin-state disable, enable and unset; its group G disable with a
  text, the member's override enable, the override removed, G enable and
  unset. r3 (base) is never touched.
- One group name in the base instance and in the view, two groups: the
  hold time of each reaches its own member (r2 and r3 agree it).
- The view removed with its neighbors (r2, r3 at its IPv6 address) in one
  commit, r2 and r3 offering no graceful restart to the view (a neighbor
  that exchanged it is told nothing at the end of its instance, in both
  modes): each is told once (Cease administrative shutdown), and r1's log
  shows one NOTIFICATION sent to each (no second one, peer de-configured,
  behind the first: bgp_delete()).
- A cold start of r1's bgpd with a view and its neighbor: both sessions
  come back, each with its instance's AS.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from identity_lib import start_dual_stack
from interface_lib import back_up, told
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    R3,
    backend,
    commit,
    loads_ok,
    log_length,
    log_since,
    neighbor,
    not_established,
    restart_bgpd,
    session,
    stays_up,
    wait_for,
)
from view_lib import (
    ADMIN_SHUTDOWN,
    BASE_AS,
    DECONFIGURED,
    NET2,
    NET3,
    VIEW,
    VIEW_AS,
    external,
    has_route,
    not_in_rib,
    notifications_sent,
    remove_view,
    route_via,
    talks_to,
    view,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# r1's and r3's IPv6 addresses on the switch (frr-dual-stack.conf, identity_lib.start_dual_stack())
R1_V6 = "2001:db8::1"
R3_V6 = "2001:db8::3"
# paths below the view
R2_IN_VIEW = "/neighbor[address='%s']" % R2
G_IN_VIEW = "/group[name='G']"
DEFAULTS_IN_VIEW = "/neighbor-defaults"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_dual_stack(request)
    yield tgen
    tgen.stop_topology()


def shut_down_with(router, before, text):
    """A check: router received one NOTIFICATION from r1 since before
    (neighbor_lib.session()), an administrative shutdown with text (None:
    any), and is down."""
    told_once = told(router, R1, before, ADMIN_SHUTDOWN)

    def check():
        got = neighbor(router, R1)
        if got.get("bgpState") == "Established":
            return "%s: the session to r1 is still Established" % router.name
        result = told_once()
        if result:
            return result
        if text is not None and got.get("lastShutdownDescription") != text:
            return "%s: the text was %r" % (
                router.name,
                got.get("lastShutdownDescription"),
            )
        return None

    return check


def commit_view(r1, **leaves):
    "Merge the view v1 with leaves and commit."
    commit(r1, {"view": [view(**leaves)]})


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_a_view_neighbor_is_made(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    external(r2, 65002, NET2)
    external(r3, 65003, NET3)
    tree = dict(INSTANCE)
    tree["view"] = [view(neighbor=[{"address": R2, "remote-as": 65002}])]
    commit(r1, tree)
    wait_for(talks_to(r2, R1, VIEW_AS), "r2 does not talk to the view", count=90)
    wait_for(has_route(r1, NET2, name=VIEW), "r1's view lacks r2's route")
    wait_for(has_route(r1, NET2, present=False), "r1's base table has r2's route")
    wait_for(not_in_rib(r1, NET2), "r1's zebra has the view's route")


def test_a_base_neighbor_beside_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before = session(r2, R1)
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["neighbor"] = [{"address": R3, "remote-as": 65003}]
    commit(r1, tree)
    wait_for(talks_to(r3, R1, BASE_AS), "r3 does not talk to the base", count=90)
    wait_for(has_route(r1, NET3), "r1's base table lacks r3's route")
    wait_for(has_route(r1, NET3, present=False, name=VIEW), "r1's view has r3's route")
    wait_for(has_route(r1, NET2, present=False), "r1's base table has r2's route")
    # each instance hands its routes to its own neighbors only
    wait_for(stays_up(r2, R1, before), "the base neighbor touched r2's session")
    wait_for(has_route(r2, NET3, present=False), "r2 has the base instance's route")
    wait_for(has_route(r3, NET2, present=False), "r3 has the view's route")


def test_the_view_hands_its_routes_on(tgen):
    """r3 joins the view at its IPv6 address (its IPv4 address is the base
    instance's): r2 gets r3's route from the view, r3 gets r2's, each with
    the view's AS in front, and only so. Then r3 leaves the view again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    commit(
        r3,
        {
            "neighbor": [
                {
                    "address": R1_V6,
                    "remote-as": "external",
                    "timers": {"connect-retry": 1},
                }
            ]
        },
    )
    before3 = session(r3, R1)
    commit_view(r1, neighbor=[{"address": R3_V6, "remote-as": 65003}])
    wait_for(talks_to(r3, R1_V6, VIEW_AS), "r3 does not talk to the view", count=90)
    wait_for(route_via(r2, NET3, "%s 65003" % VIEW_AS), "r2 lacks r3's route")
    wait_for(route_via(r3, NET2, "%s 65002" % VIEW_AS), "r3 lacks r2's route")
    wait_for(stays_up(r3, R1, before3), "the view touched r3's base session")
    remove_view(r1, "/neighbor[address='%s']" % R3_V6)
    wait_for(not_established(r3, R1_V6), "r3's view session stayed")
    wait_for(has_route(r2, NET3, present=False), "r2 kept r3's route")


def test_the_view_neighbor_changed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    commit_view(
        r1,
        neighbor=[
            {"address": R2, "admin-state": "disable", "shutdown-message": "view work"}
        ],
    )
    wait_for(shut_down_with(r2, before2, "view work"), "r2 was not told once")
    wait_for(has_route(r1, NET2, present=False, name=VIEW), "r1's view kept r2's route")
    before2 = session(r2, R1)
    remove_view(r1, R2_IN_VIEW + "/admin-state")
    wait_for(back_up(r2, R1, before2), "r2 did not come back", count=90)
    wait_for(talks_to(r2, R1, VIEW_AS), "r2 does not talk to the view")
    assert session(r2, R1)["notes"] == before2["notes"], neighbor(r2, R1)
    wait_for(stays_up(r3, R1, before3), "the view's change touched r3's session")


def test_the_view_neighbor_removed_and_made_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    remove_view(r1, R2_IN_VIEW)
    wait_for(told(r2, R1, before2, DECONFIGURED), "r2 was not told the removal")
    wait_for(not_established(r2, R1), "r2's session stayed")
    wait_for(has_route(r1, NET2, present=False, name=VIEW), "r1's view kept r2's route")
    before2 = session(r2, R1)
    commit_view(r1, neighbor=[{"address": R2, "remote-as": 65002}])
    wait_for(back_up(r2, R1, before2), "r2 did not come back", count=90)
    wait_for(talks_to(r2, R1, VIEW_AS), "r2 does not talk to the view")
    wait_for(has_route(r1, NET2, name=VIEW), "r1's view lacks r2's route")
    wait_for(stays_up(r3, R1, before3), "the view's neighbor touched r3's session")


def test_the_view_neighbor_defaults(tgen):
    """admin-state of the view's neighbor-defaults: disable, enable, unset.
    The base instance's neighbor r3 has its own neighbor-defaults."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    commit_view(
        r1,
        **{
            "neighbor-defaults": {
                "admin-state": "disable",
                "timers": {"connect-retry": 1},
            }
        }
    )
    wait_for(shut_down_with(r2, before2, None), "r2 was not told once")
    before2 = session(r2, R1)
    commit_view(r1, **{"neighbor-defaults": {"admin-state": "enable"}})
    wait_for(back_up(r2, R1, before2), "r2 did not come back", count=90)
    before2 = session(r2, R1)
    remove_view(r1, DEFAULTS_IN_VIEW + "/admin-state")
    wait_for(stays_up(r2, R1, before2), "the unset default touched r2's session")
    wait_for(stays_up(r3, R1, before3), "the view's defaults touched r3's session")


def test_the_view_peer_group_and_an_override(tgen):
    """G of the view disables with a text, r2 joins it; r2 enables itself,
    then the override goes; G enables, then its admin-state goes."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    commit_view(
        r1,
        **{
            "group": [
                {
                    "name": "G",
                    "remote-as": "external",
                    "admin-state": "disable",
                    "shutdown-message": "view group",
                }
            ],
            "neighbor": [{"address": R2, "group": "G"}],
        }
    )
    wait_for(shut_down_with(r2, before2, "view group"), "r2 was not told the group's")
    before2 = session(r2, R1)
    commit_view(r1, neighbor=[{"address": R2, "admin-state": "enable"}])
    wait_for(back_up(r2, R1, before2), "the override did not bring r2 up", count=90)
    before2 = session(r2, R1)
    remove_view(r1, R2_IN_VIEW + "/admin-state")
    wait_for(shut_down_with(r2, before2, "view group"), "the group's did not come back")
    before2 = session(r2, R1)
    commit_view(r1, **{"group": [{"name": "G", "admin-state": "enable"}]})
    wait_for(back_up(r2, R1, before2), "G enabled did not bring r2 up", count=90)
    before2 = session(r2, R1)
    remove_view(r1, G_IN_VIEW + "/admin-state")
    wait_for(stays_up(r2, R1, before2), "G's admin-state unset touched r2's session")
    wait_for(stays_up(r3, R1, before3), "the view's group touched r3's session")


def test_one_group_name_in_the_base_and_the_view(tgen):
    """G of the base instance (hold time 60, r3) and G of the view (hold
    time 30, r2) are two groups: each member agrees its group's hold time
    at its next session."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    commit(
        r1,
        {
            "group": [
                {"name": "G", "remote-as": "external", "timers": {"holdtime": 60}}
            ],
            "neighbor": [{"address": R3, "group": "G"}],
        },
    )
    commit_view(r1, **{"group": [{"name": "G", "timers": {"holdtime": 30}}]})
    for router, hold in ((r2, 30000), (r3, 60000)):
        before = session(router, R1)
        router.vtysh_cmd("clear bgp %s" % R1)
        wait_for(back_up(router, R1, before), "%s did not come back" % router.name)

        def agreed(router=router, hold=hold):
            got = neighbor(router, R1).get("bgpTimerHoldTimeMsecs")
            if got == hold:
                return None
            return "%s agreed %s ms, not %s" % (router.name, got, hold)

        wait_for(agreed, "%s did not agree its group's hold time" % router.name)


def test_the_view_removed_with_its_neighbors(tgen):
    """r3 at its IPv6 address joins the view again; then the view goes in
    one commit: r2 and r3's IPv6 session are each told once, r3's base
    session stays.

    r2 and r3 offer no graceful restart to the view first: bgpd tells a
    neighbor that exchanged the capability nothing when its instance ends
    (peer_notify_shutdown(), bgpd/bgpd.c, also in classic), so that the
    other end keeps its routes as a helper. Helper mode is the default at
    both ends."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2 = session(r2, R1)
    commit(r2, {"neighbor": [{"address": R1, "graceful-restart": {"mode": "disable"}}]})
    wait_for(back_up(r2, R1, before2), "r2 did not come back", count=90)
    commit(
        r3, {"neighbor": [{"address": R1_V6, "graceful-restart": {"mode": "disable"}}]}
    )
    commit_view(r1, neighbor=[{"address": R3_V6, "remote-as": 65003}])
    wait_for(talks_to(r3, R1_V6, VIEW_AS), "r3 does not talk to the view", count=90)
    before2, before3 = session(r2, R1), session(r3, R1)
    before3_v6 = session(r3, R1_V6)
    at = log_length(r1)
    remove_view(r1)
    wait_for(told(r2, R1, before2, ADMIN_SHUTDOWN), "r2 was not told the end")
    wait_for(told(r3, R1_V6, before3_v6, ADMIN_SHUTDOWN), "r3 was not told the end")
    wait_for(not_established(r2, R1), "r2's session stayed")
    wait_for(not_established(r3, R1_V6), "r3's view session stayed")
    lines = log_since(r1, at)
    for address in (R2, R3_V6):
        sent = notifications_sent(lines, address)
        assert len(sent) == 1, "r1 sent %s %s NOTIFICATIONs: %s" % (
            address,
            len(sent),
            sent,
        )
    wait_for(stays_up(r3, R1, before3), "the view's end touched r3's session")


def test_a_cold_start_with_a_view_and_its_neighbor(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    commit_view(r1, neighbor=[{"address": R2, "remote-as": 65002}])
    wait_for(talks_to(r2, R1, VIEW_AS), "r2 does not talk to the view", count=90)
    before2, before3 = session(r2, R1), session(r3, R1)
    restart_bgpd(r1, peers=((r2, R1), (r3, R1)))
    wait_for(back_up(r2, R1, before2), "r2 did not come back", count=90)
    wait_for(back_up(r3, R1, before3), "r3 did not come back", count=90)
    wait_for(talks_to(r2, R1, VIEW_AS), "r2 does not talk to the view")
    wait_for(talks_to(r3, R1, BASE_AS), "r3 does not talk to the base")
    wait_for(has_route(r1, NET2, name=VIEW), "r1's view lacks r2's route")
    wait_for(has_route(r1, NET3), "r1's base table lacks r3's route")
