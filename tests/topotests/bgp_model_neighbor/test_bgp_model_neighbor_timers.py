#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The timers and capabilities of a model neighbor at its three layers
(neighbor-defaults, its group G, itself), seen at r2 after
a new session: what r1 proposed and announced in its OPEN.

- holdtime from the profile, neighbor-defaults, the group and the
  neighbor, each deleted in turn: r2's negotiated hold time. r2 proposes
  180, the smaller proposal is agreed.
- keepalive and holdtime resolve each alone and raw: a member's holdtime
  180 over neighbor-defaults' keepalive 60 and holdtime 9 gives r1 a
  keepalive of 60 on the session, not the 3 of the clamped default.
- capability dynamic, link-local-next-hop and software-version on, off
  and unset at each layer, a neighbor's false under its group's true
  included: what r2 received.
- software-version in both encodings, as r2 received them (the length of
  the capability, r2's debug log): the earlier one has a length byte.
- A change of the profile (the leaf frr-defaults:defaults/profile) after
  the start: the session stays, and the next one is agreed with the new
  default.
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import edit_ok
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    backend,
    commit,
    established,
    loads_ok,
    log_length,
    log_since,
    neighbor,
    peer,
    remove,
    session,
    start,
    stays_up,
    wait_for,
)

# the profile of defaults
PROFILE_ROOT = "/frr-defaults:defaults"
DATACENTER = {"frr-defaults:defaults": {"profile": "frr-defaults:datacenter"}}

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NEIGHBOR = "/neighbor[address='%s']" % R2
GROUP = "/group[name='G']"
DEFAULTS = "/neighbor-defaults"
# BGP_MAX_SOFT_VERSION, bgpd/bgpd.h
SOFT_VERSION_MAX = 64
# bgp_capability_parse(), bgpd/bgp_open.c, with debug bgp neighbor-events
SOFT_VERSION_LINE = re.compile(
    re.escape(R1) + r" OPEN has Software Version capability \(75\), length (\d+)"
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def layer_data(layer, leaves):
    "The merge data of leaves (a dict below the entry) at one layer."
    if layer == "defaults":
        return {"neighbor-defaults": leaves}
    if layer == "group":
        return {"group": [dict(leaves, name="G")]}
    return {"neighbor": [dict(leaves, address=R2)]}


LAYER_PATH = {"defaults": DEFAULTS, "group": GROUP, "neighbor": NEIGHBOR}


def new_session(r2):
    """r2 clears its session to r1 and waits for the next one: r1's OPEN
    of it carries what r1 holds now."""
    before = session(r2, R1)["connections"]
    r2.vtysh_cmd("clear bgp %s" % R1)

    def check():
        got = neighbor(r2, R1)
        if got.get("bgpState") != "Established":
            return "r2's session is %s" % got.get("bgpState")
        if got.get("connectionsEstablished", 0) <= before:
            return "r2 is still in the session it cleared"
        return None

    wait_for(check, "r2 found no new session")


def configured_hold(r1, seconds):
    "A check: r1's bgpd holds seconds as the hold time of r2 (the commit is applied)."

    def check():
        got = neighbor(r1, R2).get("bgpTimerConfiguredHoldTimeMsecs")
        if got == seconds * 1000:
            return None
        return "r1 holds %s ms" % got

    return check


def agreed_hold(r1, r2, seconds):
    "Once r1 holds seconds, a new session: r2 agrees seconds as hold time."
    wait_for(configured_hold(r1, seconds), "r1 did not take hold time %s" % seconds)
    new_session(r2)
    got = neighbor(r2, R1).get("bgpTimerHoldTimeMsecs")
    assert got == seconds * 1000, "r2 agreed %s ms, not %s s" % (got, seconds)


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    peer(r2, 65002)
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["group"] = [{"name": "G", "remote-as": 65002}]
    tree["neighbor"] = [{"address": R2, "group": "G"}]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")


def test_holdtime_at_each_layer_and_each_deleted(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    # the profile (traditional): 180
    agreed_hold(r1, r2, 180)
    for layer, seconds in (("defaults", 90), ("group", 60), ("neighbor", 30)):
        commit(r1, layer_data(layer, {"timers": {"holdtime": seconds}}))
        agreed_hold(r1, r2, seconds)
    for layer, seconds in (("neighbor", 60), ("group", 90), ("defaults", 180)):
        remove(r1, LAYER_PATH[layer] + "/timers/holdtime")
        agreed_hold(r1, r2, seconds)


def test_a_member_holdtime_over_defaults_keeps_their_keepalive(tgen):
    """neighbor-defaults: keepalive 60, holdtime 9 (r1 holds 3 as the
    instance's keepalive). The neighbor's holdtime 180: its keepalive is
    60, the raw default, clamped to a third of its own holdtime."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, layer_data("defaults", {"timers": {"keepalive": 60, "holdtime": 9}}))
    commit(r1, layer_data("neighbor", {"timers": {"holdtime": 180}}))
    agreed_hold(r1, r2, 180)
    got = neighbor(r1, R2).get("bgpTimerKeepAliveIntervalMsecs")
    assert got == 60000, "r1 sends a KEEPALIVE every %s ms" % got
    remove(r1, NEIGHBOR + "/timers/holdtime")
    remove(r1, DEFAULTS + "/timers/keepalive")
    remove(r1, DEFAULTS + "/timers/holdtime")
    agreed_hold(r1, r2, 180)


def received(r2):
    "What r2 received of r1's capabilities (neighborCapabilities)."
    return neighbor(r2, R1).get("neighborCapabilities", {})


def dynamic_received(r2):
    return received(r2).get("dynamic") in ("received", "advertisedAndReceived")


def link_local_received(r2):
    return received(r2).get("linkLocalNextHop", {}).get("received", False)


def soft_version_received(r2):
    return "receivedSoftwareVersion" in received(r2).get("softwareVersion", {})


# the leaf, its value where no layer writes it (profile traditional), how r2 sees it
CAPABILITIES = [
    ("dynamic", False, dynamic_received),
    ("link-local-next-hop", False, link_local_received),
    ("software-version", False, soft_version_received),
]

# Each step writes (True, False) or removes (None) the leaf at one layer.
STEPS = [
    ("defaults", True),
    ("group", False),
    ("neighbor", True),
    ("group", True),
    ("neighbor", False),
    ("neighbor", None),
    ("group", None),
    ("defaults", False),
    ("defaults", None),
]


def resolved(layers, dflt):
    "The value of a leaf: the nearest layer that writes it, else dflt."
    for layer in ("neighbor", "group", "defaults"):
        if layers.get(layer) is not None:
            return layers[layer]
    return dflt


@pytest.mark.parametrize(
    "leaf,dflt,seen", CAPABILITIES, ids=[row[0] for row in CAPABILITIES]
)
def test_a_capability_at_each_layer(tgen, leaf, dflt, seen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    layers = {}
    new_session(r2)
    assert seen(r2) == dflt, "unset everywhere: %s" % received(r2)
    for layer, value in STEPS:
        if value is None:
            remove(r1, LAYER_PATH[layer] + "/capability/" + leaf)
        else:
            commit(r1, layer_data(layer, {"capability": {leaf: value}}))
        layers[layer] = value
        want = resolved(layers, dflt)
        new_session(r2)
        assert seen(r2) == want, "after %s %s at %s, r2 received %s" % (
            leaf,
            value,
            layer,
            received(r2),
        )


def soft_version_lengths(r2, at):
    "The lengths of the software version capabilities r2 logged from r1 since at."
    lines = log_since(r2, at)
    return [int(m.group(1)) for m in map(SOFT_VERSION_LINE.search, lines) if m]


def test_both_software_version_encodings(tgen):
    """The earlier encoding puts a length byte in front of the version, so
    its capability is one byte longer than the version r2 received."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, layer_data("defaults", {"capability": {"software-version": True}}))
    for latest, extra in ((False, 1), (True, 0)):
        commit(
            r1,
            layer_data(
                "neighbor",
                {"capability": {"software-version-latest-encoding": latest}},
            ),
        )
        at = log_length(r2)
        new_session(r2)
        version = received(r2).get("softwareVersion", {}).get("receivedSoftwareVersion")
        assert version, received(r2)
        lengths = soft_version_lengths(r2, at)
        want = min(len(version), SOFT_VERSION_MAX) + extra
        assert lengths and set(lengths) == {want}, "latest %s: lengths %s, not %s" % (
            latest,
            lengths,
            want,
        )
    remove(r1, NEIGHBOR + "/capability/software-version-latest-encoding")
    remove(r1, DEFAULTS + "/capability/software-version")


def test_a_profile_change_after_the_start(tgen):
    """The profile datacenter: r1 holds 9 s at once, the running session
    stays, the next one agrees 9 s. Then traditional again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    new_session(r2)
    before = session(r2, R1)
    edit_ok(r1, "merge", PROFILE_ROOT, DATACENTER)
    wait_for(configured_hold(r1, 9), "r1 did not take the datacenter hold time")
    wait_for(stays_up(r2, R1, before), "the profile change touched r2's session")
    agreed_hold(r1, r2, 9)
    edit_ok(r1, "delete", PROFILE_ROOT + "/profile")
    agreed_hold(r1, r2, 180)
