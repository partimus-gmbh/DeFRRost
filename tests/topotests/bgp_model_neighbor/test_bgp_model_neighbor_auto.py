#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What an OPEN teaches about a remote-as auto neighbor is replaced whole by
the next session, also when r1 takes that session over from the peer of
an incoming connection.

r2 (classic, AS 65002) sends r1 the route 198.51.100.0/24. r1 (model, AS
65001) has r3 as remote-as auto and passes the route on. r3 sees in the
AS_PATH whether r1 runs it as internal (r1 does not prepend 65001) or as
external (r1 prepends it).

- r3 in AS 65001 and passive, r1 connects: internal, the path is "65002".
- r1 becomes passive, r3 moves to AS 65003 and connects: r1 accepts the
  connection (local port 179) and takes the session over from the peer of
  the incoming connection. External: the path is "65001 65002". Before,
  the take-over copied the AS and kept the internal class of the first
  session, so r1 ran an eBGP neighbor as iBGP.
- An unrelated commit leaves the session: r1 compares the configured mode.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    INSTANCE,
    R1,
    R3,
    backend,
    classic,
    classic_peer,
    commit,
    established,
    loads_ok,
    neighbor,
    session,
    start,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX = "198.51.100.0/24"
# BGP_PORT_DEFAULT
BGP_PORT = 179


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def path_at(router, want):
    "A check: router has PREFIX with the AS_PATH want."

    def check():
        reply = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % PREFIX))
        found = reply.get("paths", [])
        paths = [path.get("aspath", {}).get("string") for path in found]
        if paths == [want]:
            return None
        return "%s: the AS_PATHs are %s, not [%r]" % (router.name, paths, want)

    return check


def link_at_r1(r1, internal):
    "A check: r1 runs r3 as an internal (internal) or external neighbor."

    def check():
        got = neighbor(r1, R3)
        internal_now = bool(got.get("nbrInternalLink"))
        external_now = bool(got.get("nbrExternalLink"))
        if internal_now == internal and external_now != internal:
            return None
        return "r1 runs r3 as internal %s, external %s" % (
            got.get("nbrInternalLink"),
            got.get("nbrExternalLink"),
        )

    return check


def accepted(r1):
    "A check: r1's session to r3 is Established on a connection r1 accepted."

    def check():
        got = neighbor(r1, R3)
        if got.get("bgpState") != "Established":
            return "r1's session to r3 is %s" % got.get("bgpState")
        if got.get("portLocal") != BGP_PORT:
            return "r1 opened the connection: local port %s" % got.get("portLocal")
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_r1_connects_to_r3_in_its_own_as(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    classic_peer(
        r2,
        65002,
        extra=" no bgp network import-check\n"
        " address-family ipv4 unicast\n"
        "  network %s\n"
        " exit-address-family\n" % PREFIX,
    )
    classic_peer(r3, 65001, extra=" neighbor %s passive\n" % R1)
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["neighbor"] = [
        {"address": "192.0.2.2", "remote-as": 65002},
        {"address": R3, "remote-as": "auto"},
    ]
    commit(r1, tree)
    wait_for(established(r3, R1), "r3 never reached r1")
    wait_for(link_at_r1(r1, True), "r1 does not run r3 as internal")
    wait_for(path_at(r3, "65002"), "r3 has not the path of an internal neighbor")


def test_r3_connects_from_another_as(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    # both passive for a while: nobody connects
    commit(r1, {"neighbor": [{"address": R3, "transport": {"passive-mode": True}}]})
    classic(r3, "no router bgp 65001\n")
    classic_peer(r3, 65003)
    wait_for(established(r3, R1), "r3 never reached r1 from AS 65003")
    wait_for(accepted(r1), "r1 did not take the session from the incoming connection")
    wait_for(link_at_r1(r1, False), "r1 still runs r3 as internal")
    wait_for(path_at(r3, "65001 65002"), "r3 has not the path of an external neighbor")


def test_an_unrelated_commit_leaves_the_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    before = session(r3, R1)
    commit(r1, {"update-group-coalesce-time": 1300})
    wait_for(stays_up(r3, R1, before), "the commit touched r3's session")
    wait_for(link_at_r1(r1, False), "the commit changed how r1 runs r3")
