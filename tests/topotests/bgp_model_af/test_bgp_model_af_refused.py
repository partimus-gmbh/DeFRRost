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

Refused here: a bare entry of vpn-leaking/import-from-instance in a view
(not of a view's family; built in the
base instance and the tenants, bgp_model_vpn/), a bare entry of each of
the four redistribute lists in a view (not of its family), an install-interface item, and one leaf of each family that has
one bgpd does not build (the SID and route-maps of the leaking, and
retain-all-vpn-routes). The
other lists (network, aggregate, redistribute of the base instance,
distance-by-source, the rd lists of VPN): their entries are taken, see
test_bgp_model_af_lists_refused.py for their rules. Each refused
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
    TOP,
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
from lib.mgmt_edit import config_loads_ok, edit_refused, edits_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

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


# One bare entry of each list of every instance that bgpd does not build:
# the family, the data and the node the refusal names. A list entry with
# one key is named with its key; of more keys the order is libyang's, so
# the name is checked up to the first predicate.
# none left: import-from-instance is built (VIEW_ENTRIES)
ENTRIES = []

# The redistribute lists, which bgpd builds in the base instance:
# a view takes no zebra routes, its entries are not of the family.
# import-from-instance: a view leaks nothing.
VIEW_ENTRIES = [
    (
        "ipv6-unicast",
        {"vpn-leaking": {"import-from-instance": [{"instance": "default"}]}},
        "vpn-leaking/import-from-instance[instance='default']",
    ),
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
]

# The lists of the base instance only that bgpd does not build.
BASE_ENTRIES = [
    ("ipv4-flowspec", {"install-interface": ["r1-eth0"]}, "install-interface["),
]

# One leaf of each family that has one bgpd does not build (the scalars of the
# multicast and labeled unicast families are built), written itself.
SCALARS = [
    # the leaking is built but not its SID
    (
        "ipv4-unicast",
        {"srv6-sid-export": {"behavior-dt46": True}},
        "srv6-sid-export/behavior-dt46",
    ),
    (
        "ipv6-unicast",
        {"vpn-leaking": {"export-srv6-sid": "auto"}},
        "vpn-leaking/export-srv6-sid",
    ),
    ("ipv6-flowspec", {"install-interface": ["r1-eth0"]}, "install-interface["),
    (
        "link-state",
        {"distribute-fabric-topology": {"enabled": True}},
        "distribute-fabric-topology/enabled",
    ),
    # a value equal to the default, written itself
    (
        "ipv4-unicast",
        {"srv6-sid-export": {"behavior-dt46": False}},
        "srv6-sid-export/behavior-dt46",
    ),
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


BASE = BGP + "/"
IN_VIEW = "view v1: /frr-bgp:bgp/view[name='v1']/"


def cases():
    """The node of a merge (BGP for the base instance, TOP for a view), its
    data, the text it is refused with, an id."""
    out = []
    for family, data, node in ENTRIES:
        name = node.split("[")[0].replace("/", "-")
        out.append(
            (
                BGP,
                af(family, data),
                refusal(BASE, family, node, NOT_BUILT),
                "base-" + name,
            )
        )
        # a view leaks nothing
        out.append(
            (
                TOP,
                view(af(family, data)),
                refusal(IN_VIEW, family, node, NOT_OF_FAMILY),
                "view-" + name,
            )
        )
    for family, data, node in VIEW_ENTRIES:
        name = node.split("[")[0].replace("/", "-")
        out.append(
            (
                TOP,
                view(af(family, data)),
                refusal(IN_VIEW, family, node, NOT_OF_FAMILY),
                "view-" + name,
            )
        )
    for family, data, node in BASE_ENTRIES:
        name = node.split("[")[0].replace("/", "-")
        out.append(
            (
                BGP,
                af(family, data),
                refusal(BASE, family, node, NOT_BUILT),
                "base-" + name,
            )
        )
    for family, data, node in SCALARS:
        out.append(
            (
                BGP,
                af(family, data),
                refusal(BASE, family, node, NOT_BUILT),
                "leaf-%s-%s" % (family, node.strip("[").replace("/", "-")),
            )
        )
    for family, data, node in NOT_OF_FAMILIES:
        out.append(
            (
                BGP,
                af(family, data),
                refusal(BASE, family, node, NOT_OF_FAMILY),
                "not-of-%s-%s" % (family, node.split("[")[0].replace("/", "-")),
            )
        )
    return out


CASES = cases()
IDS = [case[3] for case in CASES]
REFUSED = [case[:3] for case in CASES]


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


@pytest.mark.parametrize("path,data,message", REFUSED, ids=IDS)
def test_refused_with_bgpd(tgen, path, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" in r1.vtysh_cmd("show mgmt backend-adapter all")
    edit_refused(
        r1,
        "merge",
        path,
        {MODULE: data},
        message,
        path,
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


@pytest.mark.parametrize("path,data,message", REFUSED, ids=IDS)
def test_refused_while_bgpd_is_away(tgen, path, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" not in r1.vtysh_cmd("show mgmt backend-adapter all")
    edit_refused(r1, "merge", path, {MODULE: data}, message, path)


def test_empty_families_are_taken_while_bgpd_is_away(tgen):
    "mgmtd takes every family empty, also of a view, with a new router ID."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    families = {"address-family": {family: {} for family in FAMILIES}}
    edits_ok(
        r1,
        [
            ("merge", BGP, {MODULE: empty_families("10.0.0.2")}),
            ("merge", TOP, {MODULE: view(families)}),
        ],
    )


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
