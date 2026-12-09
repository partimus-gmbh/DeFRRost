#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
How often a change of an AS path list asks the peers that filter by it for
their routes (refresh/r1.conf .. r3.conf).

r1 (AS 65000) has the peer group PG with `filter-list A in`. r2 (AS 65001)
is a member that inherits A, r3 (AS 65003) a member that overrides it with
list B. No soft-reconfiguration inbound: a re-evaluation of a peer's routes
is a ROUTE-REFRESH r1 sends it, counted in routeRefreshSent.
"""

import json
import os

import pytest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
R2 = "192.0.2.2"
R3 = "192.0.2.3"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1", "r2", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "refresh", name + ".conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def neighbors(router):
    "show bgp neighbors as JSON, {} where it does not parse."
    try:
        return json.loads(router.vtysh_cmd("show bgp neighbors json"))
    except ValueError:
        return {}


def stats(router, peer):
    "The message statistics of peer on router, {} without them."
    return neighbors(router).get(peer, {}).get("messageStats", {})


@retry(retry_timeout=60)
def wait_routes(router):
    "Both peers are up and r1 holds the route of each."
    try:
        out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
    except ValueError:
        return "no JSON"
    have = sorted(out.get("routes", {}))
    want = ["10.1.0.0/24", "10.3.0.0/24"]
    return None if have == want else "routes %s where %s was due" % (have, want)


@retry(retry_timeout=30)
def wait_sent(router, peer, least):
    """routeRefreshSent to peer is least or more and nothing waits to be sent
    to r2 or r3: what one change queued is counted."""
    have = stats(router, peer).get("routeRefreshSent", -1)
    if have < least:
        return "routeRefreshSent %s where %s at least was due" % (have, least)
    for other in (R2, R3):
        depth = stats(router, other).get("depthOutq")
        if depth != 0:
            return "%s messages wait for %s" % (depth, other)
    return None


def test_a_list_change_asks_each_member_once(tgen):
    """A gets an entry. r2 uses A through the group: r1 asks it for its
    routes once, not once as a peer and once more as a member of PG. r3 uses
    B: nothing of its policy changed, r1 asks it for nothing."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_routes(r1) is None
    before = {peer: stats(r1, peer)["routeRefreshSent"] for peer in (R2, R3)}

    edit_ok(
        r1,
        "merge",
        "/frr-bgp-policy:bgp-policy",
        {
            "frr-bgp-policy:bgp-policy": {
                "as-path-list": [
                    {
                        "name": "A",
                        "entry": [
                            {"sequence": 10, "action": "permit", "regex": "^65009$"}
                        ],
                    }
                ]
            }
        },
    )

    assert wait_sent(r1, R2, before[R2] + 1) is None
    sent = {peer: stats(r1, peer)["routeRefreshSent"] for peer in (R2, R3)}
    want = {R2: before[R2] + 1, R3: before[R3]}
    assert sent == want, "before %s, after %s" % (before, sent)
