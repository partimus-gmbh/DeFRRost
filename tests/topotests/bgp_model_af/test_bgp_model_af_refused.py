#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The address families of an instance, which bgpd does not build: with bgpd
running and with bgpd stopped, mgmtd refuses from the same code
(bgpd/bgp_model_af_rules.c) every entry of a list below a family, whatever it
writes, and every leaf a tree writes itself, by the path of the node, as not
built or as not of its family.

Refused here: a bare entry of each list (network, aggregate, the four
redistribute lists, distance-by-source, the three rd lists of VPN,
vpn-leaking/import-from-instance) and an install-interface item, at the
base instance and in a view, and one leaf of each family. Each refused
commit leaves running and candidate as they were, and with bgpd running
what bgpd holds ("show bgp state-text") and r2's session. A commit with
every family empty is taken, with bgpd running and stopped; bgpd started
again takes mgmtd's running in full.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_lib import (
    BASE_FAMILIES,
    BGP,
    FAMILIES,
    INIT_FAILED,
    INSTANCE,
    MODULE,
    NOT_BUILT,
    NOT_OF_FAMILY,
    R1,
    backend,
    classic_peer,
    commit,
    established,
    loads_ok,
    mgmtd_log,
    router_id,
    same_session,
    session,
    start,
    state_text,
    wait_for,
)
from lib.mgmt_edit import config_loads_ok, edit_refused

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

P4 = "192.0.2.0/24"
P6 = "2001:db8::/64"

# r2's session to r1 before the refusals (session())
BEFORE = {}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def af(family, data):
    "The families of an instance with data in family."
    return {"address-family": {family: data}}


def view(data):
    "The view v1 with AS 65010 and data, as the list of the instance."
    entry = {"name": "v1", "autonomous-system": 65010}
    entry.update(data)
    return {"view": [entry]}


# One bare entry of each list of every instance: the family, the data and
# the node the refusal names. A list entry with one key is named with its
# key; of more keys the order is libyang's, so the name is checked up to
# the first predicate.
ENTRIES = [
    ("ipv4-unicast", {"network": [{"prefix": P4}]}, "network[prefix='%s']" % P4),
    ("ipv4-unicast", {"aggregate": [{"prefix": P4}]}, "aggregate[prefix='%s']" % P4),
    (
        "ipv4-unicast",
        {"redistribute": [{"protocol": "static"}]},
        "redistribute[protocol='static']",
    ),
    (
        "ipv4-unicast",
        {"redistribute-ospf-instance": [{"instance": 2}]},
        "redistribute-ospf-instance[instance='2']",
    ),
    (
        "ipv4-unicast",
        {"redistribute-table": [{"table-id": 10}]},
        "redistribute-table[table-id='10']",
    ),
    (
        "ipv6-unicast",
        {"redistribute-table-direct": [{"table-id": 10}]},
        "redistribute-table-direct[table-id='10']",
    ),
    (
        "ipv4-multicast",
        {"distance-by-source": [{"prefix": P4, "distance": 100}]},
        "distance-by-source[prefix='%s']" % P4,
    ),
    (
        "ipv6-unicast",
        {"vpn-leaking": {"import-from-instance": [{"instance": "base"}]}},
        "vpn-leaking/import-from-instance[instance='base']",
    ),
]

# The lists of the base instance only.
RD = {"administrator": 65000, "assigned-number": 7, "prefix": P4, "label": 100}
RD_IPV4 = {
    "administrator": "192.0.2.1",
    "assigned-number": 7,
    "prefix": P6,
    "label": 100,
}
BASE_ENTRIES = [
    ("ipv4-vpn", {"network": {"rd-as2": [RD]}}, "network/rd-as2["),
    ("ipv6-vpn", {"network": {"rd-ipv4": [RD_IPV4]}}, "network/rd-ipv4["),
    ("ipv4-vpn", {"network": {"rd-as4": [RD]}}, "network/rd-as4["),
    ("ipv4-flowspec", {"install-interface": ["r1-eth0"]}, "install-interface["),
]

# One leaf of each family, written itself.
SCALARS = [
    ("ipv4-unicast", {"maximum-paths": {"ebgp": 2}}, "maximum-paths/ebgp"),
    ("ipv4-multicast", {"distance": {"external": 30}}, "distance/external"),
    ("ipv4-labeled-unicast", {"maximum-paths": {"ibgp": 2}}, "maximum-paths/ibgp"),
    ("ipv6-unicast", {"prefer-global-next-hop": True}, "prefer-global-next-hop"),
    ("ipv6-multicast", {"dampening": {"enabled": True}}, "dampening/enabled"),
    ("ipv6-labeled-unicast", {"maximum-paths": {"ebgp": 4}}, "maximum-paths/ebgp"),
    ("ipv4-vpn", {"retain-all-vpn-routes": False}, "retain-all-vpn-routes"),
    ("ipv6-vpn", {"retain-all-vpn-routes": False}, "retain-all-vpn-routes"),
    ("ipv6-flowspec", {"install-interface": ["r1-eth0"]}, "install-interface["),
    (
        "link-state",
        {"distribute-fabric-topology": {"enabled": True}},
        "distribute-fabric-topology/enabled",
    ),
    # a value equal to the default, written itself
    ("ipv4-unicast", {"distance": {"external": 20}}, "distance/external"),
]

# What bgpd has not in the family or in a view.
NOT_OF_FAMILIES = [
    ("ipv4-multicast", {"maximum-paths": {"ebgp": 2}}, "maximum-paths/ebgp"),
    ("ipv6-labeled-unicast", {"dampening": {"enabled": True}}, "dampening/enabled"),
    ("ipv4-vpn", {"distance": {"local": 100}}, "distance/local"),
    ("ipv6-multicast", {"aggregate": [{"prefix": P6}]}, "aggregate[prefix='%s']" % P6),
    (
        "ipv6-unicast",
        {"redistribute-table": [{"table-id": 10}]},
        "redistribute-table[table-id='10']",
    ),
]


def refusal(prefix, family, node, text):
    """The refusal of node below family: the whole text where the name of
    node ends with its key, else the name up to its predicate."""
    path = "%saddress-family/%s/%s" % (prefix, family, node)
    if node.endswith("["):
        return path
    return "%s: %s" % (path, text)


BASE = "/frr-bgp:bgp/"
IN_VIEW = "view v1: /frr-bgp:bgp/view[name='v1']/"


def cases():
    "The data of a merge below /frr-bgp:bgp, the text it is refused with, an id."
    out = []
    for family, data, node in ENTRIES:
        name = node.split("[")[0].replace("/", "-")
        out.append(
            (af(family, data), refusal(BASE, family, node, NOT_BUILT), "base-" + name)
        )
        # a view takes no zebra routes: it has no redistribution
        text = NOT_OF_FAMILY if name.startswith("redistribute") else NOT_BUILT
        out.append(
            (
                view(af(family, data)),
                refusal(IN_VIEW, family, node, text),
                "view-" + name,
            )
        )
    for family, data, node in BASE_ENTRIES:
        name = node.split("[")[0].replace("/", "-")
        out.append(
            (af(family, data), refusal(BASE, family, node, NOT_BUILT), "base-" + name)
        )
    for family, data, node in SCALARS:
        out.append(
            (
                af(family, data),
                refusal(BASE, family, node, NOT_BUILT),
                "leaf-%s-%s" % (family, node.strip("[").replace("/", "-")),
            )
        )
    for family, data, node in NOT_OF_FAMILIES:
        out.append(
            (
                af(family, data),
                refusal(BASE, family, node, NOT_OF_FAMILY),
                "not-of-%s-%s" % (family, node.split("[")[0].replace("/", "-")),
            )
        )
    return out


CASES = cases()
IDS = [case[2] for case in CASES]
REFUSED = [case[:2] for case in CASES]


def empty_families(rid):
    "Every family of the base instance and of no view empty, with the router ID rid."
    return {
        "router-id": rid,
        "address-family": {family: {} for family in BASE_FAMILIES},
    }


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


def test_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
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
    "r2's session is the one from before the refusals."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    assert BEFORE, "no session to compare with"
    wait_for(same_session(r2, R1, BEFORE), "a refusal touched r2's session")


def test_empty_families_are_taken(tgen):
    """A commit with every family of the base instance empty is taken: the
    router ID of the same commit is in bgpd."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, empty_families("10.0.0.1"))

    def has_it():
        got = router_id(r1)
        return None if got == "10.0.0.1" else "bgpd runs with router ID %s" % got

    wait_for(has_it, "the commit with empty families did not reach bgpd")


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


def test_empty_families_are_taken_while_bgpd_is_away(tgen):
    "mgmtd takes every family empty, also of a view, with a new router ID."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    data = empty_families("10.0.0.2")
    data.update(view({"address-family": {family: {} for family in FAMILIES}}))
    commit(r1, data)


def test_bgpd_takes_the_configuration_at_its_start(tgen):
    """What mgmtd holds after the refusals is what a new bgpd takes in
    full: the router ID of the last commit, and the session to r2."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = len(mgmtd_log(r1))
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")

    def has_it():
        got = router_id(r1)
        return None if got == "10.0.0.2" else "bgpd runs with router ID %s" % got

    wait_for(has_it, "bgpd did not take the commit it missed")
    wait_for(established(r2, R1), "r2 never reached r1 again")
    failed = [
        line for line in mgmtd_log(r1)[before:].splitlines() if INIT_FAILED in line
    ]
    assert failed == [], failed
