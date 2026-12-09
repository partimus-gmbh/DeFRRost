#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The capability leaves of the model's neighbors and the plain rows,
seen at r2. r1 (AS 65001, model) has r2 twice, at its IPv4
address and at its IPv6 address (for the extended next hop capability),
both in group G (remote-as 65002).

Each leaf is set at the neighbor, set to the other value at the neighbor,
removed, set at the group, and set at the neighbor to the other value
under the group's. Where a change reaches the session only at its next
OPEN (hostname, negotiation, strict-match, ignore-received-capabilities,
as in the classic CLI), the change itself leaves r2's session (its uptime
grows) and r2 then closes it (clear bgp) to see r1's next OPEN. Where a
change resets the session (open-extended-optional-parameters,
extended-next-hop without the dynamic capability, aigp), r2 receives one
NOTIFICATION per commit.

- hostname: r2 receives r1's hostname capability or not.
- negotiation: r2 receives r1's capabilities (4-byte AS) or none.
- strict-match: r1 has IPv6 unicast toward r2, r2 has not: strict, r1
  refuses r2's OPEN (Unsupported Capability).
- ignore-received-capabilities: r2 offers IPv6 unicast only and ignores
  r1's (override-capability), r1 has IPv4 unicast only: without it r1
  refuses r2's OPEN (Unsupported Capability), with it the session comes up.
- open-extended-optional-parameters: r2 sees r1's OPEN in the extended
  format (extendedOptionalParametersLength, r2 sends the regular one). r2
  is passive toward r1 for these cases: r2 receives r1's OPEN on the
  incoming connection only, whose state bgpd moves to the configured
  peer when the session is up (peer_xfer_conn()).
- extended-next-hop: r2 receives the capability on the IPv6 session. With
  the dynamic capability on both sides a change resets the session once
  with the Cease "configuration change" all the same.
- aigp: r1 takes the AIGP metric of r2's route (r1's table).
- description: r1's own neighbor output, no session action.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from identity_lib import (
    R1_6,
    R2_6,
    capabilities,
    clear,
    path_from,
    refused_by,
    reopened,
    reset_once,
    start_dual_stack,
)
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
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

UNSUPPORTED = "OPEN Message Error/Unsupported Capability"
CONFIG_CHANGE = "Cease/Other Configuration Change"
G = "/group[name='G']"


def at(address):
    return "/neighbor[address='%s']" % address


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_dual_stack(request, names=("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def nested(path, value):
    "{'a': {'b': value}} of the path 'a/b'."
    for name in reversed(path.split("/")):
        value = {name: value}
    return value


def set_neighbor(r1, path, value, address=R2):
    entry = {"address": address}
    entry.update(nested(path, value))
    commit(r1, {"neighbor": [entry]})


def set_group(r1, path, value):
    entry = {"name": "G"}
    entry.update(nested(path, value))
    commit(r1, {"group": [entry]})


def unset_both(r1, path, address=R2):
    """Remove the group's value, then the neighbor's: what r1 holds changes
    at most once, from the value in force to the default. The other order
    puts the group's value in force between the two commits (the neighbor's
    false over the group's true becomes true, then false), a real change
    that resets a session."""
    remove(r1, G + "/" + path)
    remove(r1, at(address) + "/" + path)


def quiet_then_reopen(tgen, apply, address=R1):
    """apply() leaves r2's session to address, then r2 closes it and it
    comes up again with r1's next OPEN."""
    r2 = tgen.gears["r2"]
    before = session(r2, address)
    apply()
    wait_for(stays_up(r2, address, before), "the change touched r2's session")
    before = session(r2, address)
    clear(r2, address)
    wait_for(reopened(r2, address, before), "r2's session did not come up again")


def resets_once(tgen, apply, address=R1):
    "apply() resets r2's session to address once."
    r2 = tgen.gears["r2"]
    before = session(r2, address)
    apply()
    wait_for(reset_once(r2, address, before), "r2's session did not reset once")


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_both_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    aigp = [bgp_set("aigp-metric", "aigp-metric", "10")]
    policy(
        r2,
        [
            {
                "name": "AIGP",
                "entry": [{"sequence": 10, "action": "permit", "set-action": aigp}],
            }
        ],
    )
    peer(
        r2,
        65002,
        {"aigp": True},
        tree={
            "network-requires-rib-route": False,
            "neighbor": [
                {"address": R1_6, "remote-as": 65001, "timers": {"connect-retry": 1}}
            ],
            "address-family": {
                "ipv4-unicast": {
                    "network": [{"prefix": "10.2.0.0/24", "route-map": "AIGP"}]
                }
            },
        },
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["group"] = [{"name": "G", "remote-as": 65002}]
    tree["neighbor"] = [
        {"address": R2, "group": "G"},
        {"address": R2_6, "group": "G"},
    ]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1 over IPv4")
    wait_for(established(r2, R1_6), "r2 never reached r1 over IPv6")


# hostname


def hostname_received(r2, received):
    def check():
        got = "rcvHostName" in capabilities(r2, R1).get("hostName", {})
        if got == received:
            return None
        return "r2 received r1's hostname: %s" % got

    return check


@pytest.mark.parametrize(
    "where,value,received",
    [
        ("unset", None, True),
        ("neighbor", False, False),
        ("neighbor", True, True),
        ("unset", None, True),
        ("group", False, False),
        ("neighbor", True, True),
        ("neighbor-unset", None, False),
        ("unset", None, True),
    ],
    ids=[
        "unset",
        "neighbor-off",
        "neighbor-on",
        "removed",
        "group-off",
        "neighbor-on-under-group-off",
        "group-off-again",
        "both-removed",
    ],
)
def test_hostname(tgen, where, value, received):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    quiet_then_reopen(tgen, lambda: apply_at(r1, where, "capability/hostname", value))
    wait_for(hostname_received(r2, received), "hostname capability at r2")


def apply_at(r1, where, path, value, address=R2):
    """One step of a leaf's table: set at the neighbor or the group, remove
    the neighbor's, or remove both."""
    if where == "neighbor":
        set_neighbor(r1, path, value, address)
    elif where == "group":
        set_group(r1, path, value)
    elif where == "neighbor-unset":
        remove(r1, at(address) + "/" + path)
    else:
        unset_both(r1, path, address)


# negotiation


def capabilities_received(r2, received):
    def check():
        got = capabilities(r2, R1).get("4byteAs")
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
    quiet_then_reopen(
        tgen, lambda: apply_at(r1, where, "capability/negotiation", value)
    )
    wait_for(capabilities_received(r2, received), "capabilities at r2")


# open-extended-optional-parameters, r2 passive toward r1


def r2_passive(tgen, passive):
    "r2 becomes passive toward r1 or not: r2 resets the session, r1 reopens it."
    r2 = tgen.gears["r2"]
    before = session(r2, R1)
    commit(r2, {"neighbor": [{"address": R1, "transport": {"passive-mode": passive}}]})
    wait_for(reopened(r2, R1, before), "r2's session did not come up again")


def test_extended_format_setup(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2_passive(tgen, True)


def extended_format(r2, extended):
    def check():
        got = neighbor(r2, R1).get("extendedOptionalParametersLength")
        if neighbor(r2, R1).get("bgpState") == "Established" and got == extended:
            return None
        return "r2: extended optional parameters %s" % got

    return check


@pytest.mark.parametrize(
    "where,value,extended",
    [
        ("neighbor", True, True),
        ("neighbor", False, False),
        ("group", True, False),
        ("neighbor-unset", None, True),
        ("neighbor", False, False),
        ("unset", None, False),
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
def test_open_extended_optional_parameters(tgen, where, value, extended):
    """Each step that changes what r1 holds resets r2's session once;
    the group's value under the neighbor's other one changes nothing."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    path = "open-extended-optional-parameters"
    was = neighbor(r2, R1).get("extendedOptionalParametersLength")
    if was == extended:
        before = session(r2, R1)
        apply_at(r1, where, path, value)
        wait_for(stays_up(r2, R1, before), "an unchanged value touched r2's session")
    else:
        resets_once(tgen, lambda: apply_at(r1, where, path, value))
    wait_for(extended_format(r2, extended), "r1's OPEN format at r2")


def test_extended_format_cleanup(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2_passive(tgen, False)


# extended-next-hop, on the IPv6 session


def enhe_received(r2, received):
    def check():
        got = capabilities(r2, R1_6).get("extendedNexthop")
        if (got in ("received", "advertisedAndReceived")) == received:
            return None
        return "r2's extended next hop capability over IPv6: %s" % got

    return check


@pytest.mark.parametrize(
    "where,value,received",
    [
        ("unset", None, False),
        ("neighbor", True, True),
        ("neighbor", False, False),
        ("group", True, False),
        ("neighbor-unset", None, True),
        ("neighbor", False, False),
        ("unset", None, False),
    ],
    ids=[
        "unset",
        "neighbor-on",
        "neighbor-off",
        "group-on-under-neighbor-off",
        "group-on",
        "neighbor-off-under-group-on",
        "both-removed",
    ],
)
def test_extended_next_hop(tgen, where, value, received):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    path = "capability/extended-next-hop"
    was = enhe_received(r2, True)() is None
    if was == received:
        before = session(r2, R1_6)
        apply_at(r1, where, path, value, R2_6)
        wait_for(stays_up(r2, R1_6, before), "an unchanged value touched the session")
    else:
        resets_once(tgen, lambda: apply_at(r1, where, path, value, R2_6), R1_6)
    wait_for(enhe_received(r2, received), "extended next hop at r2")


def dynamic_negotiated(r2):
    def check():
        got = capabilities(r2, R1_6).get("dynamic")
        if got == "advertisedAndReceived":
            return None
        return "r2's dynamic capability over IPv6: %s" % got

    return check


def config_change_reset_once(r2, before):
    """A check: r2's session to r1 over IPv6 reset once (reset_once()) by
    r1's Cease "configuration change"."""
    once = reset_once(r2, R1_6, before)

    def check():
        problem = once()
        if problem:
            return problem
        reason = neighbor(r2, R1_6).get("lastNotificationReason")
        if reason == CONFIG_CHANGE:
            return None
        return "r2's last NOTIFICATION over IPv6: %r" % reason

    return check


def test_extended_next_hop_with_dynamic_capability(tgen):
    """Both sides advertise the dynamic capability on the IPv6 session:
    extended-next-hop turned on and off at the neighbor each reset r2's
    session once with r1's Cease "configuration change", as a family that
    comes or goes does, and r2 receives the capability after each OPEN as
    the value says."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    path = "capability/extended-next-hop"
    commit(r2, {"neighbor": [{"address": R1_6, "capability": {"dynamic": True}}]})
    set_neighbor(r1, "capability/dynamic", True, R2_6)
    # the dynamic capability reaches the session at its next OPEN
    before = session(r2, R1_6)
    clear(r2, R1_6)
    wait_for(reopened(r2, R1_6, before), "r2's IPv6 session did not come up again")
    wait_for(dynamic_negotiated(r2), "no dynamic capability on the IPv6 session")
    wait_for(enhe_received(r2, False), "extended next hop at r2 before")
    try:
        for value in (True, False):
            before = session(r2, R1_6)
            set_neighbor(r1, path, value, R2_6)
            wait_for(
                config_change_reset_once(r2, before),
                "extended-next-hop %s did not reset once" % value,
            )
            wait_for(enhe_received(r2, value), "extended next hop at r2")
            wait_for(dynamic_negotiated(r2), "no dynamic capability after the reset")
    finally:
        remove(r1, at(R2_6) + "/" + path)
        remove(r1, at(R2_6) + "/capability/dynamic")
        remove(r2, "/neighbor[address='%s']/capability/dynamic" % R1_6)
    before = session(r2, R1_6)
    clear(r2, R1_6)
    wait_for(reopened(r2, R1_6, before), "r2's IPv6 session after the cleanup")


# aigp


def aigp_taken(r1, taken):
    """A check: r1 has r2's 10.2.0.0/24 from the IPv4 session, with an AIGP
    metric (taken) or without. r2 sets 10 toward R1 only, r1 may add the
    cost to the next hop. r1 has the prefix from the IPv6 session to r2 as
    well, without AIGP, and that path may be the best one."""

    def check():
        path = path_from(r1, "10.2.0.0/24", R2)
        if path and ("aigpMetric" in path) == taken:
            return None
        return "r1's path of 10.2.0.0/24: %s" % path

    return check


@pytest.mark.parametrize(
    "where,value,taken",
    [
        ("unset", None, False),
        ("neighbor", True, True),
        ("neighbor", False, False),
        ("group", True, False),
        ("neighbor-unset", None, True),
        ("neighbor", False, False),
        ("unset", None, False),
    ],
    ids=[
        "unset",
        "neighbor-on",
        "neighbor-off",
        "group-on-under-neighbor-off",
        "group-on",
        "neighbor-off-under-group-on",
        "both-removed",
    ],
)
def test_aigp(tgen, where, value, taken):
    "r1 takes the AIGP metric of r2's route only with aigp toward r2."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(
        lambda: None if path_from(r1, "10.2.0.0/24", R2) else "no route",
        "r1 has no route of r2 over IPv4",
    )
    was = aigp_taken(r1, True)() is None
    if was == taken:
        before = session(r2, R1)
        apply_at(r1, where, "aigp", value)
        wait_for(stays_up(r2, R1, before), "an unchanged value touched r2's session")
    else:
        resets_once(tgen, lambda: apply_at(r1, where, "aigp", value))
    wait_for(aigp_taken(r1, taken), "AIGP at r1")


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
    before = session(r2, R1)
    apply_at(r1, where, "description", value)

    def check():
        got = neighbor(r1, R2).get("nbrDesc")
        return None if got == shown else "r1 shows the description %r" % got

    wait_for(check, "r1's description of r2")
    wait_for(stays_up(r2, R1, before), "the description touched r2's session")


# strict-match: r1 adds IPv6 unicast toward r2, which r2 does not have


def test_strict_match_setup(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    set_neighbor(r1, "address-family/ipv6-unicast/admin-state", "enable")
    wait_for(established(r2, R1), "r2 did not come back")


def match_step(tgen, path, where, value, up):
    """A change of a leaf that r1 reads at the next OPEN. An Established
    session stays and r2 then closes it; a refused one is tried again by
    r2 at once (clear bgp), and by r1 after its start timer, which grows
    with each refusal up to 120 s (bgp_stop_with_error())."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    if neighbor(r2, R1).get("bgpState") == "Established":
        before = session(r2, R1)
        apply_at(r1, where, path, value)
        wait_for(stays_up(r2, R1, before), "the change touched r2's session")
    else:
        apply_at(r1, where, path, value)
    clear(r2, R1)
    if up:
        wait_for(established(r2, R1), "r1 refused r2's OPEN", count=150)
    else:
        wait_for(refused_by(r2, R1, UNSUPPORTED), "r1 took r2's OPEN")


@pytest.mark.parametrize(
    "where,value,refused",
    [
        ("neighbor", True, True),
        ("neighbor", False, False),
        ("group", True, False),
        ("neighbor-unset", None, True),
        ("neighbor", False, False),
        ("unset", None, False),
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
def test_strict_match(tgen, where, value, refused):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    match_step(tgen, "capability/strict-match", where, value, not refused)


# ignore-received-capabilities: r2 offers IPv6 unicast only and ignores
# r1's families; r1 goes back to IPv4 unicast only


def test_ignore_received_capabilities_setup(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    remove(r1, at(R2) + "/address-family/ipv6-unicast")
    commit(
        r2,
        {
            "neighbor": [
                {
                    "address": R1,
                    "capability": {"ignore-received-capabilities": True},
                    "address-family": {
                        "ipv4-unicast": {"admin-state": "disable"},
                        "ipv6-unicast": {"admin-state": "enable"},
                    },
                }
            ]
        },
    )
    wait_for(refused_by(r2, R1, UNSUPPORTED), "r1 took an OPEN without a common family")


@pytest.mark.parametrize(
    "where,value,up",
    [
        ("neighbor", True, True),
        ("neighbor", False, False),
        ("group", True, False),
        ("neighbor-unset", None, True),
        ("neighbor", False, False),
        ("unset", None, False),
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
def test_ignore_received_capabilities(tgen, where, value, up):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    match_step(tgen, "capability/ignore-received-capabilities", where, value, up)
