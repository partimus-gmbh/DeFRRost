#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The plain rows whose effect does not show in a route of this
topology, each through every state at the peer-group G and at its member
r2 (layers_lib.steps()).

- wait-for-rpki-cache: no change touches the session; with it true and no
  RPKI cache, a new connection does not come up (r1 says why), and r2's
  own false under G's true lets it up.
- extended-link-bandwidth: each change of the flag resets the session
  once (one NOTIFICATION at r2).
- send-next-hop-characteristics, link-bandwidth-encoding and the BGP-LS
  link ids: no change touches the session.

What each flag and id does to the routes needs what this topology does
not build (multipath for the next hop characteristics, a link bandwidth
for its encodings, BGP-LS for the link ids), so what bgpd runs with is
read from its state text (show bgp state-text), next to the session at
r2.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from layers_lib import after_change, state_line, steps, write
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    backend,
    classic_peer,
    commit,
    established,
    loads_ok,
    neighbor,
    not_established,
    session,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# The lines of the classic writer (bgp_config_write_peer_global(), bgp_vty.c)
NHC = " neighbor %s send-nexthop-characteristics" % R2
UINT32 = " neighbor %s disable-link-bw-encoding-ieee" % R2
EXTENDED = " neighbor %s extended-link-bandwidth" % R2
LOCAL_ID = " neighbor %s local-link-id %%s" % R2
REMOTE_ID = " neighbor %s remote-link-id %%s" % R2
# peer_down_str[PEER_DOWN_RPKI_DOWN], bgp_fsm.c
RPKI_DOWN = "No RPKI cache server connected"
# r2 is passive: r1's connection is the only one, so no collision Cease
# from r1 adds to the NOTIFICATIONs r2 counts (peer_xfer_stats(), bgp_fsm.c).
PASSIVE = " neighbor %s passive\n" % R1


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def flag_steps(r1, r2, path, on, off, line, resets):
    """Walk path through steps(on, off): r1's state text has line exactly
    while the leaf resolves to on, and r2's session is reset once by each
    change of the flag (resets) or never touched."""
    flag = False
    for layer, value, resolved in steps(on, off):
        before = session(r2, R1)
        write(r1, layer, path, value)
        now = resolved == on
        wait_for(state_line(r1, line, now), "%s %s at %s" % (path, value, layer))
        after_change(r2, R1, before, resets and now != flag)
        flag = now


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic_peer(r2, 65002, PASSIVE)
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["peer-group"] = [{"name": "G", "remote-as": 65002}]
    tree["neighbor"] = [{"address": R2, "peer-group": "G"}]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")


def test_extended_link_bandwidth(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    flag_steps(r1, r2, "extended-link-bandwidth", True, False, EXTENDED, True)


def test_send_next_hop_characteristics(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    flag_steps(r1, r2, "send-next-hop-characteristics", True, False, NHC, False)


def test_link_bandwidth_encoding(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    flag_steps(
        r1,
        r2,
        "link-bandwidth-encoding",
        "uint32",
        "ieee-floating-point",
        UINT32,
        False,
    )


@pytest.mark.parametrize(
    "path,line",
    [("link-state-local-link-id", LOCAL_ID), ("link-state-remote-link-id", REMOTE_ID)],
    ids=["local", "remote"],
)
def test_link_state_ids(tgen, path, line):
    "Each id 7 or 9 at each layer: the state text has the resolved one alone."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for layer, value, resolved in steps(7, 9):
        before = session(r2, R1)
        write(r1, layer, path, value)
        what = "%s %s at %s" % (path, value, layer)
        for shown in (7, 9):
            wait_for(state_line(r1, line % shown, resolved == shown), what)
        after_change(r2, R1, before, False)


def test_wait_for_rpki_cache_touches_no_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for layer, value, _ in steps(True, False):
        before = session(r2, R1)
        write(r1, layer, "wait-for-rpki-cache", value)
        after_change(r2, R1, before, False)


def test_wait_for_rpki_cache_holds_a_new_connection(tgen):
    """G's true, then a new connection (clear bgp): it does not come up,
    r1 says it waits for the cache; r2's own false lets it up, with no
    other action."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    write(r1, "group", "wait-for-rpki-cache", True)
    r1.vtysh_cmd("clear bgp %s" % R2)

    def waits():
        # The peer was established before: peer_set_last_reset() (bgpd.h)
        # keeps lastResetDueTo at the clear's "User reset" and writes the
        # causes of the failed starts that follow to downLastResetDueTo.
        reason = neighbor(r1, R2).get("downLastResetDueTo")
        if reason == RPKI_DOWN:
            return None
        return "r1's last failed start of r2: %s" % reason

    wait_for(waits, "r1 does not wait for the RPKI cache")
    wait_for(not_established(r2, R1), "r2's session came up without a cache")
    write(r1, "neighbor", "wait-for-rpki-cache", False)
    wait_for(established(r2, R1), "r2's own false did not let the session up")
    before = session(r2, R1)
    write(r1, "neighbor", "wait-for-rpki-cache", None)
    write(r1, "group", "wait-for-rpki-cache", None)
    after_change(r2, R1, before, False)
