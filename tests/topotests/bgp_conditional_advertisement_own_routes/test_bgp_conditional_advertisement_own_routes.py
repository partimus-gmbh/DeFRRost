#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# r1 sends 10.10.10.9/32 to r2 while it has none of three routes: a network, a
# redistributed static route and one leaked from the VRF RED. Each of them comes
# and goes. r2 is an internal neighbor and sends no route at all, so the change of
# the own route alone has to be noticed.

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

NETWORK = "10.10.10.1/32"
STATIC = "10.10.10.2/32"
LEAKED = "10.10.10.3/32"
CONDITIONAL = "10.10.10.9/32"


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add RED type vrf table 10 && ip link set RED up")
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def _network(vrf, prefix, there):
    path = "/frr-bgp:bgp/address-family/ipv4-unicast"
    r1 = get_topogen().gears["r1"]
    if there:
        networks = {"network": [{"prefix": prefix}]}
        family = {"address-family": {"ipv4-unicast": networks}}
        mgmt_edit.edit_ok(
            r1,
            "merge",
            mgmt_edit.vrf_xpath(vrf),
            {"frr-vrf:vrf": [{"name": vrf, "frr-bgp:bgp": family}]},
        )
    else:
        path += "/network[prefix='{}']".format(prefix)
        mgmt_edit.edit_ok(r1, "delete", mgmt_edit.vrf_xpath(vrf, path))


def _static(there):
    static_model.vtysh_cmd(
        get_topogen().gears["r1"],
        "configure terminal\n {}ip route {} r1-eth0\n".format(
            "" if there else "no ", STATIC
        ),
    )


OWN_ROUTES = {
    "network": (NETWORK, lambda there: _network("default", NETWORK, there)),
    "redistributed": (STATIC, _static),
    "leaked": (LEAKED, lambda there: _network("RED", LEAKED, there)),
}


def _r2_has(*routes):
    "None when r2 has these routes and no other, else what it has."
    reply = json.loads(get_topogen().gears["r2"].vtysh_cmd("show bgp ipv4 json"))
    have = set(reply.get("routes", {}))
    return None if have == set(routes) else have


def _expect(*routes):
    _, result = topotest.run_and_expect(
        lambda: _r2_has(*routes), None, count=30, wait=1
    )
    assert result is None, "r2 has {}, not {}".format(result, routes)


@pytest.mark.parametrize("kind", OWN_ROUTES)
def test_own_route_is_noticed(kind):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    prefix, change = OWN_ROUTES[kind]

    step("r1 has none of the routes the condition asks for")
    _expect(CONDITIONAL)
    try:
        step("The {} route comes: the conditional one goes".format(kind))
        change(True)
        _expect(prefix)
    finally:
        step("The {} route goes: the conditional one comes".format(kind))
        change(False)
    _expect(CONDITIONAL)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
