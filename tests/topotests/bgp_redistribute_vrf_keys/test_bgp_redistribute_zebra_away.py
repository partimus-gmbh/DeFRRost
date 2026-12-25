#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A redistribution removed while zebra is
away withdraws the routes bgpd holds from it. The zclient forgets its
registrations when zebra goes (zclient_stop()), bgpd keeps the routes zebra
sent; the removal withdraws the routes also where the registration is
missing (no reconnect would remove them after).

r1 runs zebra, staticd and bgpd (--model) with the default instance and
the VRF instance RED, both redistributing static routes (zebra_away_frr.conf, with
debug bgp zebra: bgpd logs the loss of zebra). The routes are read in r1's
BGP tables, where the redistribution shows.

- zebra stops; once bgpd has seen it go, the default instance's
  redistribution of static routes is deleted: its static route leaves the table while zebra is
  away, RED keeps its own.
- zebra comes back: the route stays away (nothing registers it), RED's
  stays; the redistribution given again brings it back, as at a start
  of bgpd with that configuration.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

BASE_STATIC = "198.51.100.1/32"
RED_STATIC = "198.51.101.1/32"
LOST = "zebra connection lost"


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen({"s1": ("r1",)}, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(
        os.path.join(CWD, "r1/zebra_away_frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    r1.run("ip link add RED type vrf table 10")
    r1.run("ip link set RED up")
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def table(vrf):
    "The show command of the IPv4 unicast table of vrf (None: the default one)."
    if vrf is None:
        return "show bgp ipv4 unicast json"
    return "show bgp vrf {} ipv4 unicast json".format(vrf)


def has(vrf, prefix, present=True, what=None):
    "Waits until r1's BGP table of vrf has prefix (present) or not."
    r1 = get_topogen().gears["r1"]
    expected = {"routes": {prefix: [{}] if present else None}}

    def check():
        return topotest.router_json_cmp(r1, table(vrf), expected)

    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, what or "{}: {} {}".format(
        vrf or "default", prefix, "missing" if present else "still there"
    )


def losses(router):
    "How often bgpd logged the loss of zebra."
    out = router.run(
        "grep -c '{}' {}/bgpd.log || true".format(LOST, router.gearlogdir)
    ).strip()
    return int(out or 0)


def test_routes_in_place():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    has(None, BASE_STATIC)
    has("RED", RED_STATIC)


def test_removed_while_zebra_is_away():
    """zebra away, the default instance's redistribution removed: its
    route goes now, RED's stays; after zebra is back the route stays away
    until the redistribution is given again."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    before = losses(r1)
    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)

    def bgpd_saw_it():
        return None if losses(r1) > before else "bgpd did not log the loss of zebra"

    _, result = topotest.run_and_expect(bgpd_saw_it, None, count=60, wait=1)
    assert result is None, result

    edit_ok(
        r1,
        "delete",
        "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp/address-family"
        "/ipv4-unicast/redistribute[protocol='static']",
    )
    has(None, BASE_STATIC, present=False, what="the route stayed with zebra away")
    has("RED", RED_STATIC, what="RED lost its route with the default's removal")

    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "r1: starting zebra: {}".format(error)

    def bgpd_connected():
        output = json.loads(r1.vtysh_cmd("show zebra client json"))
        return None if output.get("bgp") else "bgpd not connected to zebra"

    _, result = topotest.run_and_expect(bgpd_connected, None, count=60, wait=1)
    assert result is None, "bgpd did not connect to the new zebra"

    # RED's registration came back: its route is there with the new zebra
    has("RED", RED_STATIC, what="RED's route after zebra came back")
    has(None, BASE_STATIC, present=False, what="the route came back unregistered")

    edit_ok(
        r1,
        "merge",
        "/frr-services:services",
        {
            "frr-services:services": {
                "l3vpn": [
                    {
                        "name": "default",
                        "frr-bgp:bgp": {
                            "address-family": {
                                "ipv4-unicast": {
                                    "redistribute": [{"protocol": "static"}]
                                }
                            }
                        },
                    }
                ]
            }
        },
    )
    has(None, BASE_STATIC, what="redistribute static given again")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
