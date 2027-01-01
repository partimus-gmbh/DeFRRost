#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
local-role (RFC 9234) is set, changed and taken away while the sessions are up. The
routes that r1 sends and the ones that it received follow the role, no session ends, and
a neighbor of the same update group that keeps its role gets what it got.

live_lib.py has the network.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from live_lib import (
    FEED,
    MARK,
    R1,
    R2,
    R3,
    R4,
    RECEIVERS,
    edit,
    established,
    feed,
    is_so,
    marks,
    neighbor,
    new_session,
    prefixes,
    send_routes,
    sessions,
    sessions_up,
    setting,
    start,
    update_groups,
    wait_for,
)
from lib.topogen import get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

IPS = ("ipv4", "ipv6")
# what goes out with the role toward the receiver: the route without a mark, the one with MARK
SENT = {
    None: [[None], [MARK]],
    "customer": [[None], []],
    "provider": [[65001], [MARK]],
    "peer": [[65001], []],
    "rs-server": [[65001], [MARK]],
    "rs-client": [[None], []],
}
# what stays of r3's two routes with the role toward r3
TAKEN = {
    None: [[None], [MARK]],
    "customer": [[65003], [MARK]],
    "provider": [[None], []],
    "peer": [[65003], []],
    "rs-server": [[None], []],
    "rs-client": [[65003], []],
}
STEPS = ("customer", "provider", "peer", "rs-server", "rs-client", "provider", None)


def setup_module(mod):
    start(mod)


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture(scope="module", name="feeds")
def fixture_feeds():
    "Both feeds have sent their routes."
    sessions_up()
    speakers = {last: feed(last) for last in (13, 14)}
    for last, speaker in speakers.items():
        send_routes(speaker, last)
    yield speakers
    for speaker in speakers.values():
        speaker.stop()


@pytest.fixture(autouse=True)
def no_roles():
    "Each case begins without a role."
    yield
    edit(
        *[setting(neighbor(n), "local-role", None) for n in (R2, R3, R4, FEED)],
        setting(RECEIVERS, "local-role", None)
    )


def sent_to(name):
    "What a router has of the feed of r1, by family."
    return [marks(ip, 13, name, R1) for ip in IPS]


def taken():
    "What r1 has from r3, by family."
    return [marks(ip, 14, "r1", R3) for ip in IPS]


def test_role_of_one_neighbor(feeds):
    "r2 gets each role in turn, r4 is in one update group with it before."
    wait_for(is_so(lambda: sent_to("r2"), [SENT[None]] * 2), "r2 without a role")
    wait_for(is_so(lambda: sent_to("r4"), [SENT[None]] * 2), "r4 without a role")
    for ip in IPS:
        together = lambda: any({R2, R4} <= set(group) for group in update_groups(ip))
        wait_for(is_so(together, True), "one update group in " + ip)
    before = sessions()
    for value in STEPS:
        edit(setting(neighbor(R2), "local-role", value))
        wait_for(is_so(lambda: sent_to("r2"), [SENT[value]] * 2), "r2, role %s" % value)
        assert sent_to("r4") == [SENT[None]] * 2, "r4 while r2 has role %s" % value
        for ip in IPS:
            alone = not any({R2, R4} <= set(group) for group in update_groups(ip))
            assert alone == (value is not None), "groups of %s, role %s" % (ip, value)
    assert sessions() == before, "a session ended"


def test_role_of_the_group(feeds):
    "The group's role is that of both, a role of the neighbor's own is before it."
    before = sessions()
    edit(setting(RECEIVERS, "local-role", "customer"))
    for name in ("r2", "r4"):
        wait_for(is_so(lambda: sent_to(name), [SENT["customer"]] * 2), name + ", group")
    edit(setting(neighbor(R4), "local-role", "provider"))
    wait_for(is_so(lambda: sent_to("r4"), [SENT["provider"]] * 2), "r4, its own role")
    assert sent_to("r2") == [SENT["customer"]] * 2
    edit(setting(RECEIVERS, "local-role", "peer"))
    wait_for(is_so(lambda: sent_to("r2"), [SENT["peer"]] * 2), "r2, group changed")
    assert sent_to("r4") == [SENT["provider"]] * 2
    edit(setting(neighbor(R4), "local-role", None))
    wait_for(is_so(lambda: sent_to("r4"), [SENT["peer"]] * 2), "r4, group again")
    edit(setting(RECEIVERS, "local-role", None))
    for name in ("r2", "r4"):
        wait_for(is_so(lambda: sent_to(name), [SENT[None]] * 2), name + ", no role")
    assert sessions() == before, "a session ended"


@pytest.mark.parametrize("stored", [False, True])
def test_role_for_received_routes(feeds, stored):
    "The routes of r3 are judged again: asked for, or from the ones that are kept."
    families = [
        "%s/address-family/%s-unicast" % (neighbor(R3), ip) for ip in IPS if stored
    ]
    leaf = "keep-pre-policy-routes"
    edit(*[setting(family, leaf, True) for family in families])
    try:
        wait_for(is_so(taken, [TAKEN[None]] * 2), "without a role")
        before = sessions()
        for value in STEPS:
            edit(setting(neighbor(R3), "local-role", value))
            wait_for(is_so(taken, [TAKEN[value]] * 2), "role %s" % value)
        assert sessions() == before, "a session ended"
    finally:
        edit(*[setting(family, leaf, None) for family in families])


def test_role_for_received_routes_without_refresh(feeds):
    """The feed of r1 can not be asked for its routes and r1 does not keep them: the
    session stays up, and the next one has the routes as the role says."""
    have = lambda: [marks(ip, 13, "r1", FEED) for ip in IPS]
    wait_for(is_so(have, [[[None], [MARK]]] * 2), "without a role")
    before = established(FEED)
    edit(setting(neighbor(FEED), "local-role", "provider"))
    # an edit behind it that can be seen: the one of the feed's role is done
    edit(setting(neighbor(R4), "local-role", "provider"))
    wait_for(is_so(lambda: sent_to("r4"), [SENT["provider"]] * 2), "r4")
    assert established(FEED) == before, "the session of the feed ended"
    assert have() == [[[None], [MARK]]] * 2
    # and the same way back, for the cases behind this one
    for value, want in (("provider", [[None], []]), (None, [[None], [MARK]])):
        edit(setting(neighbor(FEED), "local-role", value))
        feeds[13].stop()
        wait_for(is_so(lambda: established(FEED), 0), "the feed is gone")
        feeds[13] = feed(13)
        send_routes(feeds[13], 13)
        wait_for(is_so(have, [want] * 2), "the next session, role %s" % value)


def test_role_in_the_next_open(feeds):
    "The neighbor hears of the role with the next session."
    remote = lambda: (
        get_topogen()
        .gears["r2"]
        .vtysh_cmd("show bgp neighbors %s json" % R1, isjson=True)[R1]["remoteRole"]
    )
    edit(setting(neighbor(R2), "local-role", "provider"))
    wait_for(is_so(lambda: sent_to("r2"), [SENT["provider"]] * 2), "r2")
    assert remote() == "undefined"
    new_session(R2)
    wait_for(is_so(remote, "provider"), "the role in the OPEN")
    wait_for(is_so(lambda: sent_to("r2"), [SENT["provider"]] * 2), "r2, new session")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
