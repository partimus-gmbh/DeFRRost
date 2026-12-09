# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A family activated or deactivated on a session of the dynamic capability
restarts the session once: it comes up with the ADD-PATH state a new OPEN
exchange gives it, as the families are negotiated by the OPEN alone.

r1 (AS 65001) and r2 (AS 65002) have the dynamic capability. r2 has IPv4
and IPv6 unicast with r1, r1 IPv4 unicast only. Each step compares what
the session runs with (the families both exchange, and per router the
families in which it sends paths with IDs: it announced send, the other
announced receive) with what a new session gives after "clear bgp".

- IPv6 activated, ADD-PATH in neither direction: the session restarts.
- IPv6 deactivated: the session restarts, IPv4 alone.
- r2 sends all paths in IPv6, in its OPEN of a new session; IPv6
  activated at r1: the session restarts, r2 sends IPv6 with IDs.
- r1 sends all paths in IPv6, set while IPv6 is off: activated, the
  session restarts, r1 sends IPv6 with IDs.
- r1's send removed and its receive disabled while IPv6 is off;
  activated, the session restarts, neither sends IDs.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from session import (
    af_delete,
    af_merge,
    configure,
    established,
    neighbor,
    start,
    stat,
    wait_for,
)

pytestmark = [pytest.mark.bgpd]

R1 = "10.0.6.1"
R2 = "10.0.6.2"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of dynamic_addpath/."
    tgen = start(request, "dynamic_addpath", ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def exchanged(caps):
    "The families of a neighbor's capabilities that both sides advertised."
    return sorted(
        family
        for family, mp in caps.get("multiprotocolExtensions", {}).items()
        if mp.get("advertisedAndReceived")
    )


def state(tgen):
    """The families r1 exchanges with r2, and per router the families it
    exchanges in which it sends paths with IDs (a family that went keeps
    its flags of the OPEN)."""
    families = exchanged(neighbor(tgen.gears["r1"], R2).get("neighborCapabilities", {}))
    sends = {}
    for name, address in (("r1", R2), ("r2", R1)):
        caps = neighbor(tgen.gears[name], address).get("neighborCapabilities", {})
        addpath = caps.get("addPath", {})
        sends[name] = sorted(
            family
            for family in exchanged(caps)
            if addpath.get(family, {}).get("txAdvertised") is True
            and addpath.get(family, {}).get("rxReceived") is True
        )
    return {"families": families, "sends": sends}


def state_is(tgen, want):
    "A check: r2's session is Established and state() is want."

    def check():
        if neighbor(tgen.gears["r2"], R1).get("bgpState") != "Established":
            return "r2's session is not Established"
        got = state(tgen)
        return None if got == want else "%s, not %s" % (got, want)

    return check


def sessions(tgen):
    "r2's count of established sessions with r1."
    return stat(tgen.gears["r2"], R1, "connectionsEstablished")


def newer(tgen, count):
    "A check: r2 has a session with r1 later than the count-th, Established."

    def check():
        got = sessions(tgen)
        if got is None or got <= count:
            return "r2 still has session %s: %s" % (count, got)
        return established(tgen.gears["r2"], R1)()

    return check


def as_new_session(tgen, want, what):
    "A new session (clear bgp at r1) gives want too."
    count = sessions(tgen)
    tgen.gears["r1"].vtysh_cmd("clear bgp %s" % R2)
    wait_for(newer(tgen, count), "%s: no new session" % what)
    wait_for(state_is(tgen, want), "%s after clear bgp" % what)


def r1_ipv6(tgen, *edits):
    "edits of r1's neighbor R2 in IPv6 unicast, in one commit."
    configure(tgen.gears["r1"], *edits)


def activate(tgen, want, reset, what):
    """IPv6 activated at r1: the session restarts once (reset) or stays,
    then runs with want, as a new session does."""
    count = sessions(tgen)
    notes = stat(tgen.gears["r2"], R1, "notificationsRecv")
    assert None not in (count, notes), "r2 did not show r1"
    r1_ipv6(tgen, af_merge(R2, "ipv6-unicast", {"admin-state": "enable"}))
    if reset:
        wait_for(newer(tgen, count), "%s: the session did not restart" % what)
    wait_for(state_is(tgen, want), what)
    if reset:
        got = sessions(tgen)
        assert got == count + 1, "%s: session %s, not %d" % (what, got, count + 1)
    else:
        assert sessions(tgen) == count, "%s: a new session" % what
        assert stat(tgen.gears["r2"], R1, "notificationsRecv") == notes, (
            "%s: a NOTIFICATION" % what
        )
    as_new_session(tgen, want, what)


def deactivate(tgen):
    "IPv6 deactivated at r1: the session restarts, IPv4 alone."
    count = sessions(tgen)
    assert count is not None, "r2 did not show r1"
    r1_ipv6(tgen, af_delete(R2, "ipv6-unicast", "admin-state"))
    wait_for(newer(tgen, count), "IPv6 deactivated: the session did not restart")
    wait_for(
        state_is(tgen, {"families": ["ipv4Unicast"], "sends": {"r1": [], "r2": []}}),
        "IPv6 deactivated",
    )


def test_ipv4_alone(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(
        state_is(tgen, {"families": ["ipv4Unicast"], "sends": {"r1": [], "r2": []}}),
        "the first session",
    )


def test_activation_without_addpath_restarts(tgen):
    "No ADD-PATH in IPv6 either way: the session restarts."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    activate(
        tgen,
        {"families": ["ipv4Unicast", "ipv6Unicast"], "sends": {"r1": [], "r2": []}},
        True,
        "IPv6 without ADD-PATH",
    )


def test_activation_with_the_peers_send(tgen):
    "r2 sends all paths in IPv6 (in its OPEN): the activation restarts."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    deactivate(tgen)
    configure(
        tgen.gears["r2"], af_merge(R1, "ipv6-unicast", {"addpath": {"send": "all"}})
    )
    # a session whose OPENs have r2's send in IPv6 and no IPv6 of r1
    as_new_session(
        tgen,
        {"families": ["ipv4Unicast"], "sends": {"r1": [], "r2": []}},
        "r2's send in its OPEN",
    )
    activate(
        tgen,
        {
            "families": ["ipv4Unicast", "ipv6Unicast"],
            "sends": {"r1": [], "r2": ["ipv6Unicast"]},
        },
        True,
        "IPv6 with r2's send",
    )


def test_activation_with_our_send(tgen):
    "r1 sends all paths in IPv6, set while IPv6 is off: the activation restarts."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    deactivate(tgen)
    r1_ipv6(tgen, af_merge(R2, "ipv6-unicast", {"addpath": {"send": "all"}}))
    activate(
        tgen,
        {
            "families": ["ipv4Unicast", "ipv6Unicast"],
            "sends": {"r1": ["ipv6Unicast"], "r2": ["ipv6Unicast"]},
        },
        True,
        "IPv6 with r1's send",
    )


def test_activation_ends_held_addpath(tgen):
    """r1's send removed and its receive disabled while IPv6 is off; the
    session holds ADD-PATH of IPv6 from its OPEN: the activation restarts."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    deactivate(tgen)
    r1_ipv6(
        tgen,
        af_delete(R2, "ipv6-unicast", "addpath/send"),
        af_merge(R2, "ipv6-unicast", {"addpath": {"receive": False}}),
    )
    activate(
        tgen,
        {"families": ["ipv4Unicast", "ipv6Unicast"], "sends": {"r1": [], "r2": []}},
        True,
        "IPv6 without ADD-PATH held from the OPEN",
    )
