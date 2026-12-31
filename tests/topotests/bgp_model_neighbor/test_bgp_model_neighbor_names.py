#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The spellings the shared rules refuse (bgpd/bgp_model_rules.c), with bgpd
running and with bgpd stopped.

- A neighbor at ::ffff:192.0.2.2, an IPv4 address in IPv6 spelling: bgpd
  would run an IPv6 peer that no IPv4 connection from 192.0.2.2 finds,
  beside a second entry 192.0.2.2 for the same neighbor.
- A group named 192.0.2.99 or 2001:db8::99: a show takes a neighbor by its
  address or by the name of its group (peer_lookup_in_view(),
  bgpd/bgpd.c) and reads such a name as the address, never as the group.

Each refused commit leaves running, candidate and what bgpd shows as they
were. The neighbor 192.0.2.2, the group G and a group named local are taken,
and a show finds the member of the group local by that name.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import edit_refused
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    backend,
    commit,
    loads_ok,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

MAPPED = (
    "neighbor ::ffff:192.0.2.2: an IPv4 address in IPv6 spelling, which no IPv4 "
    "connection finds: write it as 192.0.2.2"
)
AS_ADDRESS = "show bgp neighbors reads this name as an address, not as a group"

REFUSED = [
    ({"neighbor": [{"address": "::ffff:192.0.2.2", "remote-as": 65002}]}, MAPPED),
    (
        {"group": [{"name": "192.0.2.99", "remote-as": "external"}]},
        "group 192.0.2.99: " + AS_ADDRESS,
    ),
    (
        {"group": [{"name": "2001:db8::99", "remote-as": "external"}]},
        "group 2001:db8::99: " + AS_ADDRESS,
    ),
]

IDS = ["ipv4-in-ipv6-spelling", "group-ipv4", "group-ipv6"]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1",))
    yield tgen
    tgen.stop_topology()


def state_text(router):
    return router.vtysh_cmd("show bgp state-text")


def state_unchanged(router, before):
    """A check for edit_refused(): bgpd's state text is before. It asserts
    by itself."""

    def check():
        after = state_text(router)
        assert after == before, "bgpd's state changed: %s -> %s" % (before, after)

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_ordinary_spellings_are_taken(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    tree = dict(INSTANCE)
    tree["group"] = [
        {"name": "G", "remote-as": "external"},
        {"name": "local", "remote-as": "external"},
    ]
    tree["neighbor"] = [
        {"address": "192.0.2.2", "group": "G"},
        {"address": "192.0.2.3", "group": "local"},
    ]
    commit(r1, tree)

    def shown():
        if "neighbor 192.0.2.2" in state_text(r1):
            return None
        return "bgpd does not run 192.0.2.2: %s" % state_text(r1)

    wait_for(shown, "the neighbor was not taken")

    text = r1.vtysh_cmd("show bgp neighbors local received prefix-filter")
    assert "Malformed address or name" not in text, text
    text = r1.vtysh_cmd("show bgp neighbors remote received prefix-filter")
    assert "Malformed address or name: remote" in text, text


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_with_bgpd(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: data},
        message,
        BGP,
        unchanged=state_unchanged(r1, state_text(r1)),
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
    edit_refused(tgen.gears["r1"], "merge", BGP, {MODULE: data}, message, BGP)
