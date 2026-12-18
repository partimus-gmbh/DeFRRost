#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The backoff of the connect retry timer (timers/connect-retry-backoff) of a
model neighbor at its three layers (neighbor-defaults, its group G,
itself) and from the profile of defaults: traditional backs off,
datacenter does not.

r1 has one neighbor, R3, an address on r1's link that no router has: r1
never reaches it, so the connect retry timer of the neighbor runs out
again and again. neighbor-defaults sets a connect retry time of 1 s,
which the neighbor takes, so the timer starts at 1 s. With the backoff
the time doubles at each run out (`show bgp neighbors json`,
connectRetryTimer), without it the time stays 1 s. The neighbor's
connectRetryBackoff says what r1 resolved for it.

- Unset everywhere: on under traditional, off under datacenter.
- Set at each layer against the profile, each deleted in turn.
- A change of the profile at run time: the unset leaf follows it, a set
  one stays. A time that grew falls back to the configured one once the
  backoff is off.
- A time that grew past the configured one when the backoff goes off, by
  the profile or by the leaf: the time is the configured one at once and
  the retry that waits is due within it, not when the grown time runs
  out. r2's Established session to r1
  stays up.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import edit_ok
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    R3,
    backend,
    commit,
    established,
    loads_ok,
    neighbor,
    peer,
    remove,
    session,
    start,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PROFILE_ROOT = "/frr-defaults:defaults"
LEAF = "connect-retry-backoff"
NEIGHBOR = "/neighbor[address='%s']" % R3
GROUP = "/group[name='G']"
DEFAULTS = "/neighbor-defaults"
LAYER_PATH = {"defaults": DEFAULTS, "group": GROUP, "neighbor": NEIGHBOR}
BACKOFF = {"traditional": True, "datacenter": False}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def set_profile(r1, profile):
    "Set the profile of defaults (None: delete the leaf)."
    if profile is None:
        edit_ok(r1, "delete", PROFILE_ROOT + "/profile")
    else:
        data = {"frr-defaults:defaults": {"profile": "frr-defaults:" + profile}}
        edit_ok(r1, "merge", PROFILE_ROOT, data)


def layer_data(layer, value):
    "The merge data of the leaf at one layer."
    leaves = {"timers": {LEAF: value}}
    if layer == "defaults":
        return {"neighbor-defaults": leaves}
    if layer == "group":
        return {"group": [dict(leaves, name="G")]}
    return {"neighbor": [dict(leaves, address=R3)]}


def resolved_is(r1, want):
    "A check: r1 resolved the backoff of R3 as want."

    def check():
        got = neighbor(r1, R3).get("connectRetryBackoff")
        if got == want:
            return None
        return "r1 resolved the backoff of %s as %s, not %s" % (R3, got, want)

    return check


def retry_time(r1):
    return neighbor(r1, R3).get("connectRetryTimer")


def backs_off(r1):
    "A check: the connect retry time of R3 grew past the configured 1 s."

    def check():
        got = retry_time(r1)
        if got is not None and got >= 4:
            return None
        return "the connect retry time of %s is %s s" % (R3, got)

    return check


def no_backoff(r1):
    """r1's connect retry time of R3 falls back to the configured 1 s (at
    the next run out of a grown timer) and stays it for 6 s."""
    wait_for(
        lambda: None if retry_time(r1) == 1 else "time %s s" % retry_time(r1),
        "the connect retry time of %s did not fall back to 1 s" % R3,
        count=130,
    )
    end = time.monotonic() + 6

    def check():
        got = retry_time(r1)
        assert got == 1, "the connect retry time of %s grew to %s s" % (R3, got)
        return None if time.monotonic() >= end else "still watching"

    wait_for(check, "the watch did not end", count=10)


def behaves(r1, backoff):
    "r1 resolved backoff for R3 and its connect retry timer acts so."
    wait_for(resolved_is(r1, backoff), "r1 did not resolve the backoff")
    if backoff:
        wait_for(backs_off(r1), "r1 does not back off", count=30)
    else:
        no_backoff(r1)


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_unset_follows_the_profile(tgen):
    """No layer writes the leaf: traditional backs off, datacenter does
    not, unset is traditional again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["group"] = [{"name": "G", "remote-as": 65003}]
    tree["neighbor"] = [{"address": R3, "group": "G"}]
    commit(r1, tree)
    behaves(r1, True)
    set_profile(r1, "datacenter")
    behaves(r1, False)
    set_profile(r1, "traditional")
    behaves(r1, True)
    set_profile(r1, None)
    behaves(r1, True)


def resolved(layers, dflt):
    "The value of the leaf: the nearest layer that writes it, else dflt."
    for layer in ("neighbor", "group", "defaults"):
        if layers.get(layer) is not None:
            return layers[layer]
    return dflt


@pytest.mark.parametrize("profile", ["traditional", "datacenter"])
def test_each_layer_against_the_profile(tgen, profile):
    """Each layer writes the value the profile does not give, then the
    profile's, then each is deleted: the nearest written layer counts."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    set_profile(r1, profile)
    dflt = BACKOFF[profile]
    wait_for(resolved_is(r1, dflt), "r1 did not take the profile")
    steps = [
        ("defaults", not dflt),
        ("group", dflt),
        ("neighbor", not dflt),
        ("neighbor", None),
        ("group", None),
        ("defaults", None),
    ]
    layers = {}
    for layer, value in steps:
        if value is None:
            remove(r1, LAYER_PATH[layer] + "/timers/" + LEAF)
        else:
            commit(r1, layer_data(layer, value))
        layers[layer] = value
        want = resolved(layers, dflt)
        wait_for(
            resolved_is(r1, want),
            "%s, after %s %s at %s" % (profile, LEAF, value, layer),
        )
    set_profile(r1, None)


def test_a_written_leaf_stays_at_a_profile_change(tgen):
    """neighbor-defaults writes true: datacenter does not change it. Then
    the group writes false over it: traditional does not either."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, layer_data("defaults", True))
    set_profile(r1, "datacenter")
    behaves(r1, True)
    commit(r1, layer_data("group", False))
    set_profile(r1, "traditional")
    behaves(r1, False)
    remove(r1, GROUP + "/timers/" + LEAF)
    remove(r1, DEFAULTS + "/timers/" + LEAF)
    set_profile(r1, None)
    behaves(r1, True)


def retry_state(r1):
    "R3's connect retry time (s) and when its next retry is due (ms, None: none waits)."
    got = neighbor(r1, R3)
    return got.get("connectRetryTimer"), got.get("nextConnectTimerDueInMsecs")


def grown(r1, seconds, due_ms):
    "A check: R3's time grew to seconds at least, its next retry more than due_ms away."

    def check():
        got, due = retry_state(r1)
        if got is not None and got >= seconds and due is not None and due > due_ms:
            return None
        return "time %s s, next retry in %s ms" % (got, due)

    return check


def restored(r1):
    "A check: R3's time is the configured 1 s and no retry waits longer."

    def check():
        got, due = retry_state(r1)
        if got == 1 and (due is None or due <= 1000):
            return None
        return "time %s s, next retry in %s ms" % (got, due)

    return check


def off_restores(r1, what, turn_off):
    """R3's time grows to 32 s, turn_off() turns the backoff off while more
    than 20 s of it are left: within 10 s the time is 1 s and the retry due
    within 1 s, long before the grown time would have run out."""
    wait_for(grown(r1, 32, 20000), "the time of %s did not grow" % R3, count=90)
    start = time.monotonic()
    turn_off()
    wait_for(resolved_is(r1, False), "r1 did not resolve the backoff off")
    wait_for(restored(r1), "%s left the grown time" % what, count=10)
    took = time.monotonic() - start
    assert took < 10, "%s restored the time only after %.1f s" % (what, took)
    no_backoff(r1)


def test_off_restores_a_grown_time(tgen):
    """Backed off past the configured time, then off by the profile and off
    by the leaf (neighbor-defaults, which r2 takes as well): the configured
    time and its retry at once, r2's session stays up."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    peer(r2, 65002)
    commit(r1, {"neighbor": [{"address": R2, "remote-as": 65002}]})
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(resolved_is(r1, True), "r1 did not take traditional")

    before = session(r2, R1)
    off_restores(r1, "datacenter", lambda: set_profile(r1, "datacenter"))
    set_profile(r1, None)
    wait_for(resolved_is(r1, True), "r1 did not take traditional again")

    off_restores(
        r1, "the leaf false", lambda: commit(r1, layer_data("defaults", False))
    )
    wait_for(stays_up(r2, R1, before), "turning the backoff off touched r2's session")
    remove(r1, DEFAULTS + "/timers/" + LEAF)
    behaves(r1, True)
