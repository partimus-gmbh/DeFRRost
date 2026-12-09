#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The identity and capability leaves on an interface neighbor of
the model, seen at r2. r1 (AS 65001, bgpd --model) has
the interface neighbor r1-eth0 in group G (remote-as external); r2
(AS 65002) has the interface neighbor r2-eth0. The link has no IPv4
addresses: the session runs over the IPv6 link-local addresses and r2
receives extended next hop.

- local-as: as-number at G; the neighbor's own AS with both options off
  under G's AS; one option changed; the AS alone changed; removed at the
  neighbor (G's AS with the default options again) and at G. Each step
  resets r2's session once; r2 sees the AS of r1's OPEN (remoteAs), r1's
  bgpd runs the classic line of it (show bgp state-text: no-prepend is
  prepend-on-receive false, replace-as is prepend-instance-as-on-send
  false). dual-as: r2 expects 65001 and refuses r1's local AS (Bad Peer
  AS); with dual-as r1 opens with 65001 again, and an unrelated commit
  leaves that session.
- local-role: no session action, r2 then closes the session and sees the
  role in r1's next OPEN; at the neighbor, at G under the neighbor's other
  role, at G alone, the neighbor's under G's, removed.
- hostname and negotiation: read at the next OPEN, as for an address
  neighbor (test_bgp_model_neighbor_capabilities).
- extended-next-hop true at the neighbor and at G is the value an
  interface neighbor has unset: no session action; r2 keeps receiving it
  over every commit of this module that changes another leaf.
- description: r1's own neighbor output (no observation at r2), r2's
  session untouched.
- r1's bgpd logs no setter of the model that refused, over the whole
  module.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from identity_lib import clear, refused_by, reopened, reset_once
from interface_lib import capability, setters_refused, start_two_links, talks
from layers_lib import state_line
from neighbor_lib import (
    INSTANCE,
    backend,
    commit,
    loads_ok,
    neighbor,
    remove,
    session,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1_IF = "r1-eth0"
R2_IF = "r2-eth0"
IFACE = "/interface-neighbor[interface='%s']" % R1_IF
GROUP = "/group[name='G']"
# r2 refuses r1's OPEN with this (bgpd/bgp_debug.c)
BAD_PEER_AS = "OPEN Message Error/Bad Peer AS"
# the classic line of r1's local-as (bgp_config_write_peer_global(), bgp_vty.c)
LOCAL_AS = " neighbor %s local-as %%s" % R1_IF


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request)
    yield tgen
    tgen.stop_topology()


def nested(path, value):
    "{'a': {'b': value}} of the path 'a/b'."
    for name in reversed(path.split("/")):
        value = {name: value}
    return value


def at_iface(r1, path, value):
    "Commit value at path of r1's interface neighbor."
    entry = {"interface": R1_IF}
    entry.update(nested(path, value))
    commit(r1, {"interface-neighbor": [entry]})


def at_group(r1, path, value):
    "Commit value at path of G."
    entry = {"name": "G"}
    entry.update(nested(path, value))
    commit(r1, {"group": [entry]})


def apply_at(r1, where, path, value):
    """One step of a leaf's table: set at the neighbor or at G, remove the
    neighbor's, or remove both (G's first: the neighbor's value stays in
    force until it goes, so r1 changes at most once, to the default)."""
    if where == "neighbor":
        at_iface(r1, path, value)
    elif where == "group":
        at_group(r1, path, value)
    elif where == "neighbor-unset":
        remove(r1, IFACE + "/" + path)
    else:
        remove(r1, GROUP + "/" + path)
        remove(r1, IFACE + "/" + path)


def opened_with(r2, asn):
    "A check: r2's session to r1 is Established, r1 opened it with asn."

    def check():
        got = neighbor(r2, R2_IF)
        if got.get("bgpState") == "Established" and got.get("remoteAs") == asn:
            return None
        return "r2: the session to r1 is %s with AS %s, not %s" % (
            got.get("bgpState"),
            got.get("remoteAs"),
            asn,
        )

    return check


def enhe_kept(r2):
    "r2's session is up and receives extended next hop."
    wait_for(talks(r2, R2_IF, True), "r2 lost extended next hop")


def quiet_then_reopen(r2, apply):
    """apply() leaves r2's session, then r2 closes it and it comes up again
    with r1's next OPEN."""
    before = session(r2, R2_IF)
    apply()
    wait_for(stays_up(r2, R2_IF, before), "the change touched r2's session")
    before = session(r2, R2_IF)
    clear(r2, R2_IF)
    wait_for(reopened(r2, R2_IF, before), "r2's session did not come up again")


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(
        r2,
        {
            "autonomous-system": 65002,
            "ebgp-requires-policy": False,
            "interface-neighbor": [
                {
                    "interface": R2_IF,
                    "remote-as": "external",
                    "timers": {"connect-retry": 1},
                }
            ],
        },
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["group"] = [{"name": "G", "remote-as": "external"}]
    tree["interface-neighbor"] = [{"interface": R1_IF, "group": "G"}]
    commit(r1, tree)
    wait_for(talks(r2, R2_IF, True), "r2 never reached r1", count=90)
    wait_for(opened_with(r2, 65001), "r1 opened with another AS")


# local-as


# (where, local-as data or None to remove, AS r2 sees, the state line or None)
LOCAL_AS_STEPS = [
    ("group", {"as-number": 65100}, 65100, "65100"),
    (
        "neighbor",
        {
            "as-number": 65101,
            "prepend-on-receive": False,
            "prepend-instance-as-on-send": False,
        },
        65101,
        "65101 no-prepend replace-as",
    ),
    ("neighbor", {"prepend-instance-as-on-send": True}, 65101, "65101 no-prepend"),
    ("neighbor", {"as-number": 65102}, 65102, "65102 no-prepend"),
    ("neighbor-unset", None, 65100, "65100"),
    ("group-unset", None, 65001, None),
]


@pytest.mark.parametrize(
    "where,data,asn,line",
    LOCAL_AS_STEPS,
    ids=[
        "as-number-of-the-group",
        "the-neighbor-s-own-under-the-group-s",
        "one-option-changed",
        "the-as-alone-changed",
        "removed-at-the-neighbor",
        "removed-at-the-group",
    ],
)
def test_local_as(tgen, where, data, asn, line):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    shown = [text for _, _, _, text in LOCAL_AS_STEPS if text]
    before = session(r2, R2_IF)
    if where == "group":
        commit(r1, {"group": [{"name": "G", "local-as": data}]})
    elif where == "neighbor":
        commit(r1, {"interface-neighbor": [{"interface": R1_IF, "local-as": data}]})
    elif where == "neighbor-unset":
        remove(r1, IFACE + "/local-as")
    else:
        remove(r1, GROUP + "/local-as")
    wait_for(reset_once(r2, R2_IF, before), "r2's session did not reset once")
    wait_for(opened_with(r2, asn), "r2 saw another AS")
    for text in set(shown):
        wait_for(
            state_line(r1, LOCAL_AS % text, text == line),
            "r1's local-as line %s" % text,
        )
    enhe_kept(r2)


def test_without_dual_as_r2_refuses_the_local_as(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r2, {"interface-neighbor": [{"interface": R2_IF, "remote-as": 65001}]})
    wait_for(opened_with(r2, 65001), "r2 expecting 65001 never reached r1", count=90)
    commit(
        r1,
        {
            "interface-neighbor": [
                {"interface": R1_IF, "local-as": {"as-number": 65100}}
            ]
        },
    )
    wait_for(refused_by(r2, R2_IF, BAD_PEER_AS), "r2 took r1's local AS")


def test_with_dual_as_r1_opens_with_the_instance_as(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(
        r1,
        {"interface-neighbor": [{"interface": R1_IF, "local-as": {"dual-as": True}}]},
    )
    wait_for(
        opened_with(r2, 65001), "r1 did not fall back to its instance AS", count=90
    )
    wait_for(
        state_line(r1, LOCAL_AS % "65100 dual-as", True), "r1 runs no dual-as line"
    )


def test_an_unrelated_commit_leaves_the_dual_as_session(tgen):
    """bgpd uses the instance's AS toward r2, the configured local AS is
    still 65100: nothing to apply, the session stays."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    commit(r1, {"update-group-coalesce-time": 1100})
    wait_for(stays_up(r2, R2_IF, before), "the commit touched the dual-as session")
    enhe_kept(r2)


def test_local_as_gone_r2_external_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    remove(r1, IFACE + "/local-as")
    commit(r2, {"interface-neighbor": [{"interface": R2_IF, "remote-as": "external"}]})
    wait_for(opened_with(r2, 65001), "r2 did not come back", count=90)
    wait_for(state_line(r1, LOCAL_AS % "65100 dual-as", False), "dual-as stayed")
    enhe_kept(r2)


# local-role


def role_seen(r2, role):
    "A check: r2 received role from r1 in the OPEN of its Established session."

    def check():
        got = neighbor(r2, R2_IF)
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
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    quiet_then_reopen(r2, lambda: apply_at(r1, where, "local-role", value))
    wait_for(role_seen(r2, role), "r1's role at r2")
    enhe_kept(r2)


# hostname


def hostname_received(r2, received):
    def check():
        got = "rcvHostName" in (capability(r2, R2_IF, "hostName") or {})
        if got == received:
            return None
        return "r2 received r1's hostname: %s" % got

    return check


@pytest.mark.parametrize(
    "where,value,received",
    [
        ("neighbor", False, False),
        ("group", True, False),
        ("neighbor-unset", None, True),
        ("group", False, False),
        ("neighbor", True, True),
        ("unset", None, True),
    ],
    ids=[
        "neighbor-off",
        "group-on-under-neighbor-off",
        "group-on",
        "group-off",
        "neighbor-on-under-group-off",
        "both-removed",
    ],
)
def test_hostname(tgen, where, value, received):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    quiet_then_reopen(r2, lambda: apply_at(r1, where, "capability/hostname", value))
    wait_for(hostname_received(r2, received), "hostname capability at r2")
    enhe_kept(r2)


# description


@pytest.mark.parametrize(
    "where,value,shown",
    [
        ("neighbor", "to r2", "to r2"),
        ("group", "group G", "to r2"),
        ("neighbor-unset", None, "group G"),
        ("unset", None, None),
    ],
    ids=["neighbor", "group-under-neighbor", "group", "both-removed"],
)
def test_description(tgen, where, value, shown):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    apply_at(r1, where, "description", value)

    def check():
        got = neighbor(r1, R1_IF).get("nbrDesc")
        return None if got == shown else "r1 shows the description %r" % got

    wait_for(check, "r1's description of r2")
    wait_for(stays_up(r2, R2_IF, before), "the description touched r2's session")
    enhe_kept(r2)


# extended-next-hop true: the value it has unset


@pytest.mark.parametrize(
    "where",
    ["neighbor", "group", "neighbor-unset", "unset"],
    ids=["neighbor-true", "group-true-under-neighbor-true", "group-true", "removed"],
)
def test_extended_next_hop_true_changes_nothing(tgen, where):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    apply_at(r1, where, "capability/extended-next-hop", True)
    wait_for(stays_up(r2, R2_IF, before), "true touched r2's session")
    enhe_kept(r2)


def test_no_setter_refused_so_far(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    lines = setters_refused(tgen.gears["r1"])
    assert lines == [], lines


# negotiation, last: without capabilities r1 announces no extended next hop


def capabilities_received(r2, received):
    def check():
        got = capability(r2, R2_IF, "4byteAs")
        want = "advertisedAndReceived" if received else "advertised"
        if got == want:
            return None
        return "r2's 4-byte AS capability: %s, not %s" % (got, want)

    return check


@pytest.mark.parametrize(
    "where,value,received",
    [
        ("neighbor", False, False),
        ("neighbor", True, True),
        ("group", False, True),
        ("neighbor-unset", None, False),
        ("neighbor", True, True),
        ("unset", None, True),
    ],
    ids=[
        "neighbor-off",
        "neighbor-on",
        "group-off-under-neighbor-on",
        "group-off",
        "neighbor-on-under-group-off",
        "both-removed",
    ],
)
def test_negotiation(tgen, where, value, received):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    quiet_then_reopen(r2, lambda: apply_at(r1, where, "capability/negotiation", value))
    wait_for(capabilities_received(r2, received), "capabilities at r2")
    wait_for(talks(r2, R2_IF, received), "extended next hop at r2")


def test_no_setter_refused_at_the_end(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    lines = setters_refused(tgen.gears["r1"])
    assert lines == [], lines
