#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A family the other end activates by the dynamic capability comes up with
the ADD-PATH state a new OPEN exchange gives it, also where this end
changed its ADD-PATH after its OPEN.

r1 (model) has IPv4 and IPv6 unicast with r2, r2 (classic, AS 65002,
passive) IPv4 alone; both have the dynamic capability. Read at r2: the
families both exchange, the ones in which r2 sends paths with IDs and the
ones in which r1 does.

- r1 sends all paths in IPv6, set while IPv6 is not negotiated: the
  session stays.
- r2 activates IPv6. Its decision reads r1's OPEN, which announced IPv6
  without send: it sends the capability message alone. r1's send changed
  since that OPEN: r1 resets the session once, and in the new session r1
  sends IPv6 with IDs, as a new session from the start does.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_af_lib import (
    R1,
    R2,
    after_change,
    backend,
    classic,
    classic_peer,
    established,
    loads_ok,
    neighbor,
    put,
    session,
    start,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def tree(send=None):
    "r1's tree: r2 with the dynamic capability and IPv6 unicast; send: its addpath send."
    ipv6 = {"admin-state": "enable"}
    if send is not None:
        ipv6["addpath"] = {"send": send}
    entry = {
        "address": R2,
        "remote-as": 65002,
        "capability": {"dynamic": True},
        "address-family": {"ipv6-unicast": ipv6},
    }
    return tree_of([entry])


def r2_state(r2):
    """At r2: the families r1 and r2 exchange, and the ones of them in which
    r2 sends paths with IDs and in which r1 does; None without the
    capabilities."""
    caps = neighbor(r2, R1).get("neighborCapabilities")
    if caps is None:
        return None
    families = sorted(
        family
        for family, mp in caps.get("multiprotocolExtensions", {}).items()
        if mp.get("advertisedAndReceived")
    )
    addpath = caps.get("addPath", {})

    def both(family, ours, theirs):
        flags = addpath.get(family, {})
        return flags.get(ours) is True and flags.get(theirs) is True

    return {
        "families": families,
        "r2 sends": [f for f in families if both(f, "txAdvertised", "rxReceived")],
        "r1 sends": [f for f in families if both(f, "rxAdvertised", "txReceived")],
    }


def state_is(r2, want):
    "A check: r2's session to r1 is Established and r2_state() is want."

    def check():
        if established(r2, R1)() is not None:
            return established(r2, R1)()
        got = r2_state(r2)
        return None if got == want else "%s, not %s" % (got, want)

    return check


IPV4_ALONE = {"families": ["ipv4Unicast"], "r2 sends": [], "r1 sends": []}
R1_SENDS_IPV6 = {
    "families": ["ipv4Unicast", "ipv6Unicast"],
    "r2 sends": [],
    "r1 sends": ["ipv6Unicast"],
}


def test_the_session_comes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    classic_peer(
        r2,
        65002,
        R1,
        " neighbor %s passive\n neighbor %s capability dynamic\n" % (R1, R1),
    )
    put(r1, tree())
    wait_for(state_is(r2, IPV4_ALONE), "IPv4 alone")


def test_send_while_not_negotiated_stays(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    put(r1, tree("all"))
    after_change(r2, R1, before, False)
    wait_for(state_is(r2, IPV4_ALONE), "IPv4 alone after r1's send")


def test_activation_by_the_peer_resets(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    before = session(r2, R1)
    classic(
        r2,
        "router bgp 65002\n"
        " address-family ipv6 unicast\n"
        "  neighbor %s activate\n"
        " exit-address-family\n" % R1,
    )
    after_change(r2, R1, before, True)
    wait_for(state_is(r2, R1_SENDS_IPV6), "IPv6 with r1's send")


def test_as_a_new_session(tgen):
    "A new session (clear bgp at r2) gives the same."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    before = session(r2, R1)
    r2.vtysh_cmd("clear bgp %s" % R1)

    def came_back():
        if session(r2, R1)["connections"] <= before["connections"]:
            return "r2: still the session of %s" % before
        return established(r2, R1)()

    wait_for(came_back, "r2's new session")
    wait_for(state_is(r2, R1_SENDS_IPV6), "IPv6 with r1's send in a new session")
