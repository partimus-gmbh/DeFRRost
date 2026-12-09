#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An interface neighbor of the model on an interface that does not exist
yet: the commit takes it (the YANG does not ask for the
interface), bgpd runs the neighbor without an address, and when the link
r1-late to r2-late appears the session comes up, as r2 sees it.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import start_two_links, talks
from neighbor_lib import INSTANCE, backend, commit, loads_ok, neighbor, wait_for

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1_IF = "r1-late"
R2_IF = "r2-late"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request)
    yield tgen
    tgen.stop_topology()


def waits_for_its_interface(r1):
    "A check: r1 runs the interface neighbor on r1-late, without an address."

    def check():
        got = neighbor(r1, R1_IF)
        down = got.get("bgpState") != "Established"
        if got.get("bgpNeighborAddr") == "none" and down:
            return None
        return "r1's neighbor on %s: %s" % (R1_IF, got)

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_an_interface_that_does_not_exist_yet(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["interface-neighbor"] = [{"interface": R1_IF, "remote-as": "external"}]
    commit(r1, tree)
    wait_for(waits_for_its_interface(r1), "r1 does not run the neighbor")


def test_the_interface_appears_and_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises(
        "ip link add %s type veth peer name %s netns %d" % (R1_IF, R2_IF, r2.net.pid)
    )
    r1.cmd_raises("ip link set %s up" % R1_IF)
    r2.cmd_raises("ip link set %s up" % R2_IF)
    commit(
        r2,
        {
            "autonomous-system": 65002,
            "ebgp-requires-policy": False,
            "interface-neighbor": [
                {
                    "interface": R2_IF,
                    "remote-as": "external",
                    "timers": {"connect-retry": 1},
                }
            ],
        },
    )
    wait_for(talks(r2, R2_IF, True), "r2 never reached r1 on the new link", count=120)
