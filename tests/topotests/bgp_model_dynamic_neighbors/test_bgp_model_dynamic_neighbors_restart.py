#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Graceful restart of a dynamic neighbor of the model. r1 (model, the
helper) knows r2 only through a range; r2 (classic, frr-gr.conf) restarts
gracefully with a restart time of 300 s and announces 172.16.2.2/32.

When r2's bgpd is killed, r1 keeps the dynamic neighbor in its restart wait
and the route as stale. r2's bgpd comes back and connects: r1 takes the
connection into the waiting neighbor (its second established session),
and the route is fresh again, long before the restart time ends.
"""

import json
import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from dynamic_lib import (
    INSTANCE,
    R2,
    backend,
    commit,
    group,
    loads_ok,
    neighbor,
    ranges,
    wait_for,
)
from lib.common_config import start_router_daemons
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX = "172.16.2.2/32"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "r2/frr-gr.conf"), extra_daemons=["bgpd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def route(r1, stale):
    "A check: r1 has PREFIX from r2, stale or not."

    def check():
        reply = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast %s json" % PREFIX))
        paths = reply.get("paths", [])
        if len(paths) != 1:
            return "r1's paths of %s: %s" % (PREFIX, reply)
        if bool(paths[0].get("stale")) != stale:
            return "r1's path of %s is stale: %s" % (PREFIX, paths[0].get("stale"))
        return None

    return check


def dynamic_peer(r1, state, connections):
    """A check: r1 runs r2 as a dynamic neighbor in state (Established or
    not, None) with connections established sessions."""

    def check():
        got = neighbor(r1, R2)
        if not got:
            return "r1 runs no neighbor %s" % R2
        if got.get("peerSubnetRangeGroup") != "192.0.2.2/32":
            return "r1's neighbor %s is of no range: %s" % (
                R2,
                got.get("peerSubnetRangeGroup"),
            )
        if (got.get("bgpState") == "Established") != (state == "Established"):
            return "r1's neighbor %s is %s" % (R2, got.get("bgpState"))
        if got.get("connectionsEstablished") != connections:
            return "r1's neighbor %s has %s sessions" % (
                R2,
                got.get("connectionsEstablished"),
            )
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_a_restarting_dynamic_neighbor_comes_back_into_its_wait(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    data = dict(INSTANCE)
    data["peer-group"] = [group("G", 65002)]
    data.update(ranges(("192.0.2.2/32", "G")))
    commit(r1, data)
    wait_for(dynamic_peer(r1, "Established", 1), "r2 as a dynamic neighbor")
    wait_for(route(r1, False), "r2's route at r1")

    r2.vtysh_cmd("write memory")
    r2.signal_locked_pidfile("/var/run/frr/bgpd.pid", signal.SIGKILL)
    r2.run("rm -f /var/run/frr/bgpd.pid /var/run/frr/bgpd.vty")
    wait_for(dynamic_peer(r1, None, 1), "r1 keeps the waiting dynamic neighbor")
    wait_for(route(r1, True), "r1 keeps r2's route as stale")

    start_router_daemons(tgen, "r2", ["bgpd"])
    r2.run("vtysh -b -f /etc/frr/frr.conf >/dev/null 2>&1 || true")
    wait_for(
        dynamic_peer(r1, "Established", 2),
        "r1 takes the reconnect into the waiting neighbor",
        count=90,
    )
    wait_for(route(r1, False), "r2's route is fresh again")
