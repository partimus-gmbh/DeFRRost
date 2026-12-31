#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# r1 sends its static routes to r2 and r3, with an advertisement interval of 60 s,
# and 10.10.10.2/32 while it has no route 10.10.10.1/32. The two sessions come up
# together within the coalesce time, so that they share one subgroup and its queue.
#
# A first new route goes out and starts the interval, a second one waits for its
# end. Then the condition becomes met: both neighbors move to another update
# group, one behind the other. Each has the route that was waiting as well as the
# conditional one. In between the condition is asked so seldom that the route waits
# for sure.

import os
import sys
import json
import pytest

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import mgmt_edit
from lib import static_model
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

CONDITION = "10.10.10.1/32"
CONDITIONAL = "10.10.10.2/32"
SENT = "10.10.10.3/32"
WAITING = "10.10.10.4/32"
NEIGHBORS = {"r2": "192.168.1.2", "r3": "192.168.2.2"}


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def _routes(name):
    reply = json.loads(get_topogen().gears[name].vtysh_cmd("show bgp ipv4 json"))
    return set(reply.get("routes", {}))


def _have(*routes):
    "None when r2 and r3 have these routes and no other, else what they have."
    now = {name: _routes(name) for name in NEIGHBORS}
    return None if all(have == set(routes) for have in now.values()) else now


def _apart():
    "None when r2 and r3 are in one subgroup, else the subgroups."
    reply = json.loads(
        get_topogen().gears["r1"].vtysh_cmd("show bgp ipv4 unicast update-groups json")
    )
    groups = [
        set(subgroup["peers"])
        for group in reply.get("default", {}).values()
        for subgroup in group.get("subGroup", [])
    ]
    return None if set(NEIGHBORS.values()) in groups else groups


def _condition_asked_every(seconds):
    mgmt_edit.edit_ok(
        get_topogen().gears["r1"],
        "merge",
        mgmt_edit.vrf_xpath("default"),
        {
            "frr-vrf:vrf": [
                {
                    "name": "default",
                    "frr-bgp:bgp": {"conditional-advertisement-interval": seconds},
                }
            ]
        },
    )


def test_waiting_route_goes_with_the_neighbor():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    step("The condition is not met: r2 and r3 have the static route alone")
    _, result = topotest.run_and_expect(
        lambda: _have(CONDITION), None, count=60, wait=1
    )
    assert result is None, "the routes at the start: {}".format(result)
    r1.vtysh_cmd("clear bgp *")
    _, result = topotest.run_and_expect(_apart, None, count=60, wait=1)
    assert result is None, "r2 and r3 share no subgroup: {}".format(result)
    _, result = topotest.run_and_expect(
        lambda: _have(CONDITION), None, count=60, wait=1
    )
    assert result is None, "the routes behind the reset: {}".format(result)
    result = _apart()
    assert result is None, "r2 and r3 share no subgroup any more: {}".format(result)

    step("A new route starts the advertisement interval")
    _condition_asked_every(240)
    static_model.vtysh_cmd(
        r1, "configure terminal\n ip route {} r1-eth0\n".format(SENT)
    )
    _, result = topotest.run_and_expect(
        lambda: _have(CONDITION, SENT), None, count=90, wait=1
    )
    assert result is None, "the first new route: {}".format(result)

    step("One more waits for its end, and the condition becomes met")
    static_model.vtysh_cmd(
        r1,
        "configure terminal\n ip route {} r1-eth0\n no ip route {} r1-eth0\n".format(
            WAITING, CONDITION
        ),
    )
    held = _have(CONDITION, SENT)
    assert held is None, "nothing waited, the run does not show the case: {}".format(
        held
    )
    _condition_asked_every(5)
    _, result = topotest.run_and_expect(
        lambda: _have(SENT, WAITING, CONDITIONAL), None, count=30, wait=1
    )
    assert result is None, "the routes behind the move: {}".format(result)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
