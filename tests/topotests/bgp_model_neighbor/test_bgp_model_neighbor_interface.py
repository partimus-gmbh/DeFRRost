#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Interface neighbors of the model, as r2 sees them: r1 (bgpd
--model) has the interface neighbor r1-eth0, r2 (classic) the interface
neighbor r2-eth0, on a link without IPv4 addresses, so the session runs
over the IPv6 link-local addresses.

- made: r2 reaches r1 over a link-local address and receives extended next
  hop, which an interface neighbor announces where no layer writes it;
- changed: a new remote-as that still accepts r2's AS with the same kind
  and the same OPEN of r1 keeps the session (external, 65002, auto, in
  turn); one that does not (65003, internal) ends it with a NOTIFICATION,
  and 65002 brings it back; admin-state disable with a text shuts it down
  with the text, enable brings it back;
- committed again with an unrelated change: r2's session stays;
- removed: r2 receives Cease "peer de-configured" and stays down; made
  again: up again;
- a member of a peer-group: the group's admin-state disable shuts it down,
  the member's own enable brings it back, the override removed shuts it
  down again;
- the interface down and up: the session goes and comes back. r1 takes
  it down at once (fast external fall-over, bgp_ifp_down(),
  bgpd/bgp_zebra.c); r2, behind the switch, keeps its link and its session
  until its hold time ends, so r2's neighbor runs with a hold time of 9 s.

"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import (
    ADMIN_SHUTDOWN,
    DECONFIGURED,
    back_up,
    start_two_links,
    talks,
    told,
)
from neighbor_lib import (
    INSTANCE,
    backend,
    classic,
    commit,
    established,
    loads_ok,
    neighbor,
    not_established,
    remove,
    session,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1_IF = "r1-eth0"
R2_IF = "r2-eth0"
IFACE = "/interface-neighbor[interface='%s']" % R1_IF
GROUP = "/peer-group[name='G']"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request)
    yield tgen
    tgen.stop_topology()


def entries(**leaves):
    "r1's interface neighbor on r1-eth0 with leaves, as the list of the instance."
    entry = {"interface": R1_IF}
    entry.update(leaves)
    return {"interface-neighbor": [entry]}


def shut_down_with(r2, text):
    "A check: r2's session to r1 is down, its last NOTIFICATION a shutdown with text."

    def check():
        got = neighbor(r2, R2_IF)
        if got.get("bgpState") == "Established":
            return "r2's session is still Established"
        if got.get("lastNotificationReason") != ADMIN_SHUTDOWN:
            return "r2's last NOTIFICATION: %s" % got.get("lastNotificationReason")
        if got.get("lastShutdownDescription") != text:
            return "r2's shutdown text: %r" % got.get("lastShutdownDescription")
        return None

    return check


def over_link_local(r2):
    "A check: r2's session to r1 runs over r1's IPv6 link-local address."

    def check():
        got = neighbor(r2, R2_IF)
        addr = got.get("bgpNeighborAddr", "")
        if got.get("bgpState") == "Established" and addr.startswith("fe80:"):
            return None
        return "r2's session to r1: %s over %s" % (got.get("bgpState"), addr)

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_made_the_session_runs_over_link_local(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s interface remote-as external\n"
        " neighbor %s timers connect 1\n"
        " neighbor %s timers 3 9\n" % (R2_IF, R2_IF, R2_IF),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree.update(entries(**{"remote-as": "external"}))
    commit(r1, tree)
    wait_for(over_link_local(r2), "r2 never reached r1", count=90)
    # extended next hop: true for an interface neighbor where no layer writes it
    wait_for(talks(r2, R2_IF, True), "r2 received no extended next hop")
    wait_for(established(r1, R1_IF), "r1 does not show the session")


def shown_remote_as(r1, text):
    "A check: r1's state-text gives its interface neighbor remote-as text."

    def check():
        line = " neighbor %s interface remote-as %s" % (R1_IF, text)
        if line in r1.vtysh_cmd("show bgp state-text").splitlines():
            return None
        return "r1's state-text has no line %r" % line

    return check


def left(r2, before):
    """A check: r2's session to r1 of before (session()) ended with a
    NOTIFICATION from r1."""

    def check():
        now = session(r2, R2_IF)
        if now["notes"] <= before["notes"]:
            return "r2: no NOTIFICATION from r1 since %s" % before
        return None

    return check


@pytest.mark.parametrize("remote_as", ["65002", "external", "auto", "65002"])
def test_a_new_remote_as_that_still_accepts_keeps_the_session(tgen, remote_as):
    """r2 is in 65002: each of these accepts it, with the same kind and
    the same AS in r1's OPEN. The mode is stored, no NOTIFICATION."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(established(r2, R2_IF), "r2's session is down")
    before = session(r2, R2_IF)
    value = int(remote_as) if remote_as.isdigit() else remote_as
    commit(r1, entries(**{"remote-as": value}))
    wait_for(shown_remote_as(r1, remote_as), "r1 did not store %s" % remote_as)
    wait_for(
        stays_up(r2, R2_IF, before), "remote-as %s touched the session" % remote_as
    )


@pytest.mark.parametrize("remote_as", [65003, "internal"])
def test_a_new_remote_as_that_refuses_ends_the_session(tgen, remote_as):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(established(r2, R2_IF), "r2's session is down")
    before = session(r2, R2_IF)
    commit(r1, entries(**{"remote-as": remote_as}))
    wait_for(left(r2, before), "remote-as %s did not end the session" % remote_as)
    commit(r1, entries(**{"remote-as": 65002}))
    wait_for(back_up(r2, R2_IF, before), "the session is not back", count=90)


def test_disable_with_a_text_and_enable(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    commit(r1, entries(**{"admin-state": "disable", "shutdown-message": "maintenance"}))
    wait_for(told(r2, R2_IF, before, ADMIN_SHUTDOWN), "r2 was not told once")
    wait_for(shut_down_with(r2, "maintenance"), "r2 saw no shutdown with the text")
    remove(r1, IFACE + "/admin-state")
    remove(r1, IFACE + "/shutdown-message")
    wait_for(back_up(r2, R2_IF, before), "the session is not back", count=90)


def test_the_same_interface_committed_again_keeps_the_session(tgen):
    """The entry as it is, with an unrelated instance leaf: r1 calls nothing
    for it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(established(r2, R2_IF), "r2's session is down")
    before = session(r2, R2_IF)
    tree = entries(**{"remote-as": 65002})
    tree["update-group-coalesce-time"] = 1100
    commit(r1, tree)
    wait_for(stays_up(r2, R2_IF, before), "the commit touched r2's session")


def test_removed_and_made_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    remove(r1, IFACE)
    wait_for(told(r2, R2_IF, before, DECONFIGURED), "r2 was not told the removal")
    wait_for(not_established(r2, R2_IF), "r2's session stayed")
    assert neighbor(r1, R1_IF) == {}, "r1 still runs %s" % R1_IF
    commit(r1, entries(**{"remote-as": "external"}))
    wait_for(back_up(r2, R2_IF, before), "the session is not back", count=90)
    wait_for(talks(r2, R2_IF, True), "r2 received no extended next hop")


def test_a_member_takes_the_group_value_and_its_override(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    # the group's disable reaches the member, which keeps no remote-as of its own
    before = session(r2, R2_IF)
    group = {
        "name": "G",
        "remote-as": "external",
        "admin-state": "disable",
        "shutdown-message": "group",
    }
    tree = entries(**{"peer-group": "G"})
    tree["peer-group"] = [group]
    commit(r1, tree)
    remove(r1, IFACE + "/remote-as")
    wait_for(shut_down_with(r2, "group"), "the group's disable is not at r2")
    wait_for(told(r2, R2_IF, before, ADMIN_SHUTDOWN), "r2 was not told once")
    # the member's own enable over the group's disable
    before = session(r2, R2_IF)
    commit(r1, entries(**{"admin-state": "enable"}))
    wait_for(back_up(r2, R2_IF, before), "the enable did not bring it back", count=90)
    # the override removed: the group's disable again
    before = session(r2, R2_IF)
    remove(r1, IFACE + "/admin-state")
    wait_for(told(r2, R2_IF, before, ADMIN_SHUTDOWN), "r2 was not told once")
    wait_for(shut_down_with(r2, "group"), "the group's disable is not back")
    # the group enabled again
    before = session(r2, R2_IF)
    remove(r1, GROUP + "/admin-state")
    wait_for(back_up(r2, R2_IF, before), "the session is not back", count=90)


def test_the_interface_down_and_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(established(r2, R2_IF), "r2's session is down")
    before = session(r2, R2_IF)
    r1.run("ip link set %s down" % R1_IF)
    wait_for(not_established(r1, R1_IF), "r1's session stayed with the link down")
    # r2's link to the switch stays up: its hold time (9 s) ends the session
    wait_for(not_established(r2, R2_IF), "r2's session stayed with the link down")
    r1.run("ip link set %s up" % R1_IF)
    wait_for(back_up(r2, R2_IF, before), "the session is not back", count=120)
