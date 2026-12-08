#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What mgmtd refuses of the neighbors of views with bgpd running and with bgpd
stopped, from the same code (bgpd/bgp_model_rules.c). r1 (bgpd --model) runs
the BGP of l3vpn default (AS 65001) and the view v1 (AS 65010) with the
neighbor r2 (classic, remote-as external).

Refused, each naming what it is about:
- one address in l3vpn default and in a view, and in two views: they
  share the listening socket of the default VRF and its TCP MD5 key per
  address, and one of them takes a connection from the address;
- an interface neighbor of a view;
- a member of a view's peer-group that has no remote-as, beside a group
  of the same name with remote-as in l3vpn default: the view's
  neighbor resolves in the view.

A refused commit leaves running and candidate as they were, and with
bgpd running, what bgpd holds and r2's session. A new bgpd takes what
mgmtd holds after the refusals in full.
"""

import os
import sys

import pytest
from lib.mgmt_edit import config_loads_ok, edit_refused

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    INSTANCE,
    MODULE,
    R1,
    R2,
    adapters,
    backend,
    classic,
    commit,
    edit_path,
    loads_ok,
    session,
    start,
    stays_up,
    wait_for,
)
from view_lib import VIEW_AS, talks_to, view

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# mgmtd's warning on a refused initial transfer (mgmtd/mgmt_txn_cfg.c)
INIT_FAILED = "Initial config of 'bgpd' failed"

# The texts of bgpd/bgp_model_rules.c and bgpd/bgp_model.h.
SHARED = (
    "l3vpn default and the views share the addresses of the default VRF, an "
    "address is a neighbor of one of them"
)
VIEW_INTERFACE = (
    "a view has no interface neighbors: it shares the interfaces of the default "
    "VRF with l3vpn default, use a neighbor by its address"
)
REMOTE_AS = "remote-as: neither the neighbor nor its peer-group %s sets it"

R4 = "192.0.2.4"

REFUSED = [
    (
        {"neighbor": [{"address": R2, "remote-as": 65002}]},
        "neighbor %s is in l3vpn default and in view v1: %s" % (R2, SHARED),
    ),
    (
        {"view": [view("v2", 65020, neighbor=[{"address": R2, "remote-as": 65002}])]},
        "neighbor %s is in view v1 and in view v2: %s" % (R2, SHARED),
    ),
    (
        {
            "view": [
                view(
                    **{
                        "interface-neighbor": [
                            {"interface": "r1-eth0", "remote-as": "external"}
                        ]
                    }
                )
            ]
        },
        "view v1: /frr-bgp:bgp/view[name='v1']/interface-neighbor[interface='r1-eth0']: "
        + VIEW_INTERFACE,
    ),
    (
        {
            "view": [
                view(
                    **{
                        "peer-group": [{"name": "G"}],
                        "neighbor": [{"address": R4, "peer-group": "G"}],
                    }
                )
            ]
        },
        "view v1: neighbor %s: %s" % (R4, REMOTE_AS % "G"),
    ),
]

IDS = [
    "base-and-view",
    "two-views",
    "view-interface-neighbor",
    "view-group-resolves-in-the-view",
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def state_text(router):
    return router.vtysh_cmd("show bgp state-text")


def mgmtd_log(router):
    return router.run("cat %s/mgmtd.log" % router.gearlogdir)


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_view_neighbor_runs(tgen):
    "l3vpn default's BGP with G (remote-as external), the view with r2."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as external\n"
        " neighbor %s timers connect 1\n" % (R1, R1),
    )
    tree = dict(INSTANCE)
    tree["peer-group"] = [{"name": "G", "remote-as": "external"}]
    tree["view"] = [view(neighbor=[{"address": R2, "remote-as": 65002}])]
    commit(r1, tree)
    wait_for(talks_to(r2, R1, VIEW_AS), "r2 does not talk to the view", count=90)


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_with_bgpd(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert "bgpd" in adapters(r1)
    state, before = state_text(r1), session(r2, R1)

    def unchanged():
        assert state_text(r1) == state, "bgpd's state changed"
        wait_for(stays_up(r2, R1, before), "the refused commit touched r2's session")

    path = edit_path(data)
    edit_refused(r1, "merge", path, {MODULE: data}, message, path, unchanged=unchanged)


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
    assert "bgpd" not in adapters(r1)
    path = edit_path(data)
    edit_refused(r1, "merge", path, {MODULE: data}, message, path)


def test_bgpd_takes_the_configuration_at_its_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = len(mgmtd_log(r1))
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(talks_to(r2, R1, VIEW_AS), "r2 does not talk to the view", count=90)
    failed = [
        line for line in mgmtd_log(r1)[before:].splitlines() if INIT_FAILED in line
    ]
    assert failed == [], failed
