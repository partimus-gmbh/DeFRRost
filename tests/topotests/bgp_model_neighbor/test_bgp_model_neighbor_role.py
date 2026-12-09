#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
local-role and one-administrative-domain of the model's
neighbors, and its refusals, with bgpd running and stopped.

r1 (AS 65001, model) has r2 (AS 65002, external) in group G and r3
(AS 65001, internal). r3 sends 10.3.0.0/24 with local preference 200.

- local-role on the external session: no session action, r2 then sees
  the role in r1's next OPEN; at the group, and the neighbor's other role
  under the group's. local-role-strict-mode while r2 announces no role:
  the session resets and r1 refuses r2's OPEN (Role Mismatch).
- one-administrative-domain: r1 sends r2 the local preference only on an
  EBGP-OAD session (r2 takes it, it has oad toward r1). The change keeps
  the session, the routes go out again. At the group, and the neighbor's
  false under the group's true.
- Refused, each by its text, running, candidate and what bgpd runs left
  as they were, and the sessions too: local-role where local-as makes the
  session internal, local-role with remote-as auto, one-administrative-
  domain on an internal session, ignore-received-capabilities of the
  group with strict-match of the member, a local-as option without
  as-number, local-as equal to the instance's AS. The same with bgpd
  stopped; bgpd then starts with what mgmtd kept and the sessions come up.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from identity_lib import clear, path_has, refused_by, reopened, start_dual_stack
from lib.mgmt_edit import config_loads_ok, edit_refused
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    R1,
    R2,
    R3,
    backend,
    bgp_set,
    commit,
    established,
    loads_ok,
    neighbor,
    peer,
    policy,
    remove,
    session,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R2_PATH = "/neighbor[address='%s']" % R2
G_PATH = "/group[name='G']"
ROLE_MISMATCH = "OPEN Message Error/Role Mismatch"

# The texts of bgpd/bgp_model_rules.c.
EXTERNAL_ONLY = "%s needs an external session, %s"
OPTIONS_ONLY = (
    "local-as: prepend-on-receive, prepend-instance-as-on-send and dual-as are "
    "set only beside as-number"
)
AUTO = "remote-as auto leaves the type to the peer's OPEN"
MATCH_BOTH = (
    "capability/ignore-received-capabilities and capability/strict-match are "
    "both true: they exclude each other"
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_dual_stack(request)
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    peer(r2, 65002, {"one-administrative-domain": True})
    local_pref = [bgp_set("set-local-preference", "local-pref", "200")]
    policy(
        r3,
        [
            {
                "name": "LP",
                "entry": [
                    {"sequence": 10, "action": "permit", "set-action": local_pref}
                ],
            }
        ],
    )
    commit(
        r3,
        {
            "autonomous-system": 65001,
            "network-requires-rib-route": False,
            "neighbor": [
                {
                    "address": R1,
                    "remote-as": 65001,
                    "timers": {"connect-retry": 1},
                    "address-family": {"ipv4-unicast": {"export-route-map": "LP"}},
                }
            ],
            "address-family": {
                "ipv4-unicast": {"network": [{"prefix": "10.3.0.0/24"}]}
            },
        },
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["group"] = [{"name": "G", "remote-as": 65002}]
    tree["neighbor"] = [
        {"address": R2, "group": "G"},
        {"address": R3, "remote-as": "internal"},
    ]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(established(r3, R1), "r3 never reached r1")
    wait_for(path_has(r2, "10.3.0.0/24", "locPrf", None), "r2 took a local preference")


# local-role


def role_seen(r2, role):
    "A check: r2 received role from r1 in the OPEN of its Established session."

    def check():
        got = neighbor(r2, R1)
        if got.get("bgpState") == "Established" and got.get("remoteRole") == role:
            return None
        return "r2: %s, r1's role %s" % (got.get("bgpState"), got.get("remoteRole"))

    return check


@pytest.mark.parametrize(
    "where,value,role",
    [
        ("neighbor", "provider", "provider"),
        ("neighbor", "peer", "peer"),
        ("group", "provider", "peer"),
        ("neighbor-unset", None, "provider"),
        ("neighbor", "rs-server", "rs-server"),
        ("unset", None, "undefined"),
    ],
    ids=[
        "neighbor",
        "neighbor-other",
        "group-under-neighbor",
        "group",
        "neighbor-under-group",
        "both-removed",
    ],
)
def test_local_role(tgen, where, value, role):
    """No session action: r2's session stays, then r2 closes it and sees
    the role in r1's next OPEN."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    if where == "neighbor":
        commit(r1, {"neighbor": [{"address": R2, "local-role": value}]})
    elif where == "group":
        commit(r1, {"group": [{"name": "G", "local-role": value}]})
    elif where == "neighbor-unset":
        remove(r1, R2_PATH + "/local-role")
    else:
        # the group's first: the neighbor's value stays in force until
        # it goes, so r1 changes once, to the default
        remove(r1, G_PATH + "/local-role")
        remove(r1, R2_PATH + "/local-role")
    wait_for(stays_up(r2, R1, before), "the role touched r2's session")
    before = session(r2, R1)
    clear(r2, R1)
    wait_for(reopened(r2, R1, before), "r2's session did not come up again")
    wait_for(role_seen(r2, role), "r1's role at r2")


def test_strict_mode_without_a_role_at_r2(tgen):
    """r2 announces no role; r1 turns strict: the session resets, then r1
    refuses r2's OPEN."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(established(r2, R1), "r2 is not up")
    before = session(r2, R1)
    strict = {"address": R2, "local-role": "provider", "local-role-strict-mode": True}
    commit(r1, {"neighbor": [strict]})
    wait_for(refused_by(r2, R1, ROLE_MISMATCH), "r1 took r2's OPEN without a role")
    assert session(r2, R1)["notes"] > before["notes"], session(r2, R1)


def test_strict_mode_off_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    remove(r1, R2_PATH + "/local-role-strict-mode")
    remove(r1, R2_PATH + "/local-role")
    clear(r2, R1)
    wait_for(established(r2, R1), "r2 did not come back", count=150)


# one-administrative-domain


@pytest.mark.parametrize(
    "where,value,preference",
    [
        ("neighbor", True, 200),
        ("neighbor", False, None),
        ("group", True, None),
        ("neighbor-unset", None, 200),
        ("neighbor", False, None),
        ("unset", None, None),
    ],
    ids=[
        "neighbor-on",
        "neighbor-off",
        "group-on-under-neighbor-off",
        "group-on",
        "neighbor-off-under-group-on",
        "both-removed",
    ],
)
def test_one_administrative_domain(tgen, where, value, preference):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    leaf = "one-administrative-domain"
    before = session(r2, R1)
    if where == "neighbor":
        commit(r1, {"neighbor": [{"address": R2, leaf: value}]})
    elif where == "group":
        commit(r1, {"group": [{"name": "G", leaf: value}]})
    elif where == "neighbor-unset":
        remove(r1, R2_PATH + "/" + leaf)
    else:
        # the group's first, as in test_local_role
        remove(r1, G_PATH + "/" + leaf)
        remove(r1, R2_PATH + "/" + leaf)
    wait_for(path_has(r2, "10.3.0.0/24", "locPrf", preference), "r2's preference")
    wait_for(stays_up(r2, R1, before), "the change touched r2's session")


# refused


def state_text(router):
    return router.vtysh_cmd("show bgp state-text")


def unchanged(r1, r2, r3):
    """A check for edit_refused(): what r1's bgpd runs and the sessions at
    r2 and r3 are as before. It asserts by itself."""
    text = state_text(r1)
    up2, up3 = session(r2, R1), session(r3, R1)

    def check():
        assert state_text(r1) == text, "r1's bgpd changed: %s" % state_text(r1)
        for router, before in ((r2, up2), (r3, up3)):
            now = session(router, R1)
            assert now["notes"] == before["notes"], (router.name, before, now)
            assert now["connections"] == before["connections"], (router.name, now)

    return check


REFUSED = [
    (
        {
            "neighbor": [
                {
                    "address": R2,
                    "local-as": {"as-number": 65002},
                    "local-role": "peer",
                }
            ]
        },
        "neighbor %s: " % R2 + EXTERNAL_ONLY % ("local-role", "this one is internal"),
    ),
    (
        {
            "neighbor": [
                {"address": "192.0.2.4", "remote-as": "auto", "local-role": "peer"}
            ]
        },
        "neighbor 192.0.2.4: " + EXTERNAL_ONLY % ("local-role", AUTO),
    ),
    (
        {"neighbor": [{"address": R3, "one-administrative-domain": True}]},
        "neighbor %s: " % R3
        + EXTERNAL_ONLY % ("one-administrative-domain", "this one is internal"),
    ),
    (
        {
            "group": [
                {"name": "G", "capability": {"ignore-received-capabilities": True}}
            ],
            "neighbor": [{"address": R2, "capability": {"strict-match": True}}],
        },
        "neighbor %s: " % R2 + MATCH_BOTH,
    ),
    (
        {"neighbor": [{"address": R2, "local-as": {"dual-as": True}}]},
        "neighbor %s: " % R2 + OPTIONS_ONLY,
    ),
    (
        {"neighbor": [{"address": R2, "local-as": {"as-number": 65001}}]},
        "neighbor %s: local-as/as-number 65001 is the instance's autonomous-system"
        % R2,
    ),
]

IDS = [
    "role-where-local-as-makes-it-internal",
    "role-with-remote-as-auto",
    "oad-on-internal",
    "ignore-of-the-group-strict-of-the-member",
    "local-as-option-without-as-number",
    "local-as-of-the-instance",
]


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_with_bgpd(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    wait_for(established(r2, R1), "r2 is not up")
    edit_refused(
        r1, "merge", BGP, {MODULE: data}, message, BGP, unchanged=unchanged(r1, r2, r3)
    )


def test_bgpd_stops(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_while_bgpd_is_away(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(r1, "merge", BGP, {MODULE: data}, message, BGP)


def test_bgpd_starts_with_what_mgmtd_kept(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(established(r2, R1), "r2 did not come back", count=150)
    wait_for(established(r3, R1), "r3 did not come back", count=150)
