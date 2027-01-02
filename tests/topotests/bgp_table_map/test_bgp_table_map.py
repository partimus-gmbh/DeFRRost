#!/usr/bin/env python
# SPDX-License-Identifier: ISC

import functools, json, os, pytest, re, sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import (
    edit_ok,
    vrf_xpath,
)

pytestmark = [pytest.mark.bgpd]


def setup_module(mod):
    topodef = {"s1": ("r1", "r2")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for router in router_list.values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_table_map():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _bgp_converge():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast summary json"))
        expected = {
            "peers": {
                "10.255.0.2": {
                    "remoteAs": 65002,
                    "state": "Established",
                    "peerState": "OK",
                },
            },
            "totalPeers": 1,
        }

        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_converge,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't converge initial state"

    def _bgp_with_table_map():
        output = json.loads(r1.vtysh_cmd("show ip fib json"))
        expected = {
            "10.0.0.1/32": [],
            "10.0.0.2/32": None,
        }

        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_with_table_map,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "Should contain only one of two shared networks"

    #
    # Unset table-map
    #
    edit_ok(
        r1,
        "delete",
        "/frr-vrf:vrf[name='default']/frr-bgp:bgp/address-family/ipv4-unicast/rib-route-map",
    )

    def _bgp_without_table_map():
        output = json.loads(r1.vtysh_cmd("show ip fib json"))
        expected = {
            "10.0.0.1/32": [],
            "10.0.0.2/32": [],
        }

        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_without_table_map,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "Shouldn't contain both shared routes"

    #
    # Reset table-map
    #
    edit_ok(
        r1,
        "merge",
        vrf_xpath("default"),
        {
            "frr-vrf:vrf": [
                {
                    "name": "default",
                    "frr-bgp:bgp": {
                        "address-family": {
                            "ipv4-unicast": {"rib-route-map": "TableMap"}
                        }
                    },
                }
            ]
        },
    )

    test_func = functools.partial(
        _bgp_with_table_map,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "Should contain only one of two shared networks"


def test_bgp_table_map_deny_after_attribute_change():
    """
    A route installed in zebra must be withdrawn when an attribute change
    makes the table-map deny it, instead of staying stale in the RIB/FIB.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def _bgp_route_in_rib(installed):
        output = json.loads(r1.vtysh_cmd("show ip route 10.0.0.1/32 json"))
        if installed:
            expected = {
                "10.0.0.1/32": [
                    {"protocol": "bgp", "selected": True, "installed": True}
                ]
            }
        else:
            expected = {"10.0.0.1/32": None}

        return topotest.json_cmp(output, expected)

    def _bgp_route_community(community):
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast 10.0.0.1/32 json"))
        if community:
            expected = {"paths": [{"community": {"string": community}}]}
        else:
            expected = {"paths": [{"community": None}]}

        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_route_in_rib, True)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "10.0.0.1/32 should be installed before the change"

    #
    # Tag 10.0.0.1/32 with a community the table-map denies
    #
    edit_ok(
        r2,
        "merge",
        vrf_xpath("default"),
        {
            "frr-vrf:vrf": [
                {
                    "name": "default",
                    "frr-bgp:bgp": {
                        "address-family": {
                            "ipv4-unicast": {
                                "network": [
                                    {"prefix": "10.0.0.1/32", "route-map": "SetBlock"}
                                ]
                            }
                        }
                    },
                }
            ]
        },
    )

    test_func = functools.partial(_bgp_route_community, "65002:999")
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "10.0.0.1/32 should be received with community 65002:999"

    test_func = functools.partial(_bgp_route_in_rib, False)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "10.0.0.1/32 denied by table-map is still in the RIB (stale)"

    #
    # Remove the community, 10.0.0.1/32 is permitted again
    #
    edit_ok(
        r2,
        "delete",
        "/frr-vrf:vrf[name='default']/frr-bgp:bgp/address-family/ipv4-unicast/network[prefix='10.0.0.1/32']/route-map",
    )

    test_func = functools.partial(_bgp_route_community, None)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "10.0.0.1/32 should be received without community"

    test_func = functools.partial(_bgp_route_in_rib, True)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "10.0.0.1/32 should be installed again"


def _restart_state(r1):
    vrf = r1.vtysh_cmd("show bgp vrfs json", isjson=True).get("vrfs", {})
    routes = r1.vtysh_cmd("show bgp ipv4 unicast json", isjson=True)
    return {
        "waits": vrf.get("default", {}).get("grRouteSyncPending"),
        "routes": sorted(routes.get("routes", {})),
    }


def _admin_state(router, value):
    entry = {"name": "default", "frr-bgp:bgp": {"admin-state": value}}
    edit_ok(router, "merge", vrf_xpath("default"), {"frr-vrf:vrf": [entry]})


def _startup_ends(router):
    """
    The window in which router says that it has just started begins again, with
    the restart-time of its frr.conf, and ends.
    """
    path = os.path.join(router.gearlogdir, "bgpd.log")
    router.vtysh_cmd("debug bgp graceful-restart")
    _admin_state(router, "disable")
    begins = os.path.getsize(path)
    _admin_state(router, "enable")

    def ended():
        with open(path, encoding="utf-8", errors="replace") as log:
            log.seek(begins)
            return "VRF default: Startup timer expired" in log.read()

    _, result = topotest.run_and_expect(ended, True, count=30, wait=1)
    assert result is True, "%s: the end of its startup window" % router.name


@pytest.mark.parametrize("fib", [False, True], ids=["at-once", "after-install"])
def test_bgp_table_map_restart(fib):
    """
    zebra has no answer for a route that the table-map keeps from it, so a
    graceful restart must not wait for one: the wait ends long before the 120
    seconds that bound it. It opens only for a neighbor that has not just
    started itself, so that window of r2 is over before.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _startup_ends(tgen.gears["r2"])
    edit_ok(
        r1,
        "merge",
        vrf_xpath("default"),
        {
            "frr-vrf:vrf": [
                {
                    "name": "default",
                    "frr-bgp:bgp": {
                        "advertise-after-fib-install": fib,
                        "graceful-restart": {
                            "mode": "restarter",
                            "preserve-forwarding-state": True,
                        },
                    },
                }
            ]
        },
    )
    options = r1.net.daemons_options.get("bgpd", "")
    r1.net.killRouterDaemons(["bgpd"])
    r1.net.daemons_options["bgpd"] = options + " -K"
    try:
        error = r1.net.startRouterDaemons(["bgpd"])
    finally:
        r1.net.daemons_options["bgpd"] = options
    assert not error, "r1: starting bgpd: %s" % error

    topotest.expect_within(
        lambda: _restart_state(r1),
        {"waits": False, "routes": ["10.0.0.1/32", "10.0.0.2/32"]},
        45,
        "r1: the wait of the restart, and its routes",
    )
    fib_routes = r1.vtysh_cmd("show ip fib json", isjson=True)
    assert "10.0.0.1/32" in fib_routes and "10.0.0.2/32" not in fib_routes


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
