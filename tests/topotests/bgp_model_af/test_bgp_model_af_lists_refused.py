#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The rules on the entries of the lists of a family, on the final tree alone,
in the shared rules (bgpd/bgp_model_af_rules.c): mgmtd refuses the same
commit with bgpd running and with bgpd stopped, by the path of the entry.

Refused: redistribute-table-direct of table 254 (and 255 in IPv6), the
network fe80::/64, an IPv6 network in IPv4 unicast, an aggregate of a host
route, eigrp in IPv6, label-index 0. Each refused commit leaves running,
candidate, what bgpd holds and r2's session as they were; bgpd started
again takes mgmtd's running in full.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_lib import (
    BGP,
    INIT_FAILED,
    INSTANCE,
    MODULE,
    NOT_OF_FAMILY,
    R1,
    backend,
    classic_peer,
    commit,
    established,
    loads_ok,
    mgmtd_log,
    same_session,
    session,
    start,
    state_text,
    wait_for,
)
from lib.mgmt_edit import config_loads_ok, edit_refused

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BASE = "/frr-bgp:bgp/address-family/"

# the texts of bgpd/bgp_model.h
LINK_LOCAL = "a link-local prefix cannot be originated"
NOT_OF_AFI = "the prefix is not one of this address family"
HOST = "an aggregate of a host route aggregates nothing"
TABLE = "table-direct cannot take routing table %u"
LABEL_INDEX_ZERO = "label-index 0 is no label index in bgpd, give 1 or more"

# the family, its data, the node the refusal names and the text
CASES = [
    (
        "ipv4-unicast",
        {"redistribute-table-direct": [{"table-id": 254}]},
        "redistribute-table-direct[table-id='254']",
        TABLE % 254,
        "table-direct-254",
    ),
    (
        "ipv6-unicast",
        {"redistribute-table-direct": [{"table-id": 255}]},
        "redistribute-table-direct[table-id='255']",
        TABLE % 255,
        "table-direct-255",
    ),
    (
        "ipv6-unicast",
        {"network": [{"prefix": "fe80::/64"}]},
        "network[prefix='fe80::/64']",
        LINK_LOCAL,
        "link-local-network",
    ),
    (
        "ipv4-unicast",
        {"network": [{"prefix": "2001:db8::/64"}]},
        "network[prefix='2001:db8::/64']",
        NOT_OF_AFI,
        "ipv6-network-in-ipv4",
    ),
    (
        "ipv4-unicast",
        {"aggregate": [{"prefix": "192.0.2.1/32"}]},
        "aggregate[prefix='192.0.2.1/32']",
        HOST,
        "host-aggregate",
    ),
    (
        "ipv6-unicast",
        {"redistribute": [{"protocol": "eigrp"}]},
        "redistribute[protocol='eigrp']",
        NOT_OF_FAMILY,
        "eigrp-in-ipv6",
    ),
    (
        "ipv4-labeled-unicast",
        {"network": [{"prefix": "192.0.2.0/24", "label-index": 0}]},
        "network[prefix='192.0.2.0/24']",
        LABEL_INDEX_ZERO,
        "label-index-0",
    ),
]
REFUSED = [
    ({"address-family": {fam: data}}, "%s%s/%s: %s" % (BASE, fam, node, text))
    for fam, data, node, text, _ in CASES
]
IDS = [case[4] for case in CASES]

BEFORE = {}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def state_unchanged(router, before):
    """A check for edit_refused(): bgpd's state text is before. It asserts
    by itself."""

    def check():
        after = state_text(router)
        assert after == before, "bgpd's state changed: %s -> %s" % (before, after)

    return check


def test_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    classic_peer(r2, 65002)
    commit(r1, INSTANCE)
    wait_for(established(r2, R1), "r2 never reached r1")
    BEFORE.update(session(r2, R1))


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_with_bgpd(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" in r1.vtysh_cmd("show mgmt backend-adapter all")
    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: data},
        message,
        BGP,
        unchanged=state_unchanged(r1, state_text(r1)),
    )


def test_the_refusals_left_the_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert BEFORE, "no session to compare with"
    wait_for(
        same_session(tgen.gears["r2"], R1, BEFORE), "a refusal touched r2's session"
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
    assert "bgpd" not in r1.vtysh_cmd("show mgmt backend-adapter all")
    edit_refused(r1, "merge", BGP, {MODULE: data}, message, BGP)


def test_bgpd_takes_the_configuration_at_its_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = len(mgmtd_log(r1))
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(established(r2, R1), "r2 never reached r1 again")
    failed = [
        line for line in mgmtd_log(r1)[before:].splitlines() if INIT_FAILED in line
    ]
    assert failed == [], failed
