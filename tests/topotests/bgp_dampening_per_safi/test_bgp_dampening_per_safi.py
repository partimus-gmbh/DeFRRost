#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2024 by
# Donatas Abraitis <donatas@opensourcerouting.org>
#

import os
import re
import sys
import json
import pytest
import functools

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok
from lib.common_config import step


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


def test_bgp_dampening_per_peer():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def _show_dampening_parameters():
        output = json.loads(r1.vtysh_cmd("show ip bgp dampening parameters json"))
        expected = {
            "halfLifeSecs": 60,
            "reusePenalty": 1,
            "suppressPenalty": 1,
            "maxSuppressTimeSecs": 60,
            "maxSuppressPenalty": 2,
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _show_dampening_parameters,
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, "Can't show BGP per-safi dampening parameters"

    def _converge():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast 10.10.10.10/32 json"))
        expected = {
            "paths": [
                {
                    "valid": True,
                    "nexthops": [
                        {
                            "hostname": "r2",
                            "accessible": True,
                        }
                    ],
                }
            ]
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _converge,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't converge"

    ####
    # Withdraw 10.10.10.10/32, and check if it's flagged as history.
    ####
    edit_ok(
        r2,
        "delete",
        "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp/address-family",
    )

    def _check_bgp_dampening_history():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast 10.10.10.10/32 json"))
        expected = {
            "paths": [
                {
                    "dampeningHistoryEntry": True,
                    "nexthops": [
                        {
                            "hostname": "r2",
                            "accessible": True,
                        }
                    ],
                }
            ],
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _check_bgp_dampening_history,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "10.10.10.10/32 is not flagged as history entry"

    ####
    # Reannounce 10.10.10.10/32, and check if it's flagged as dampened.
    ####
    edit_ok(
        r2,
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
                                    "redistribute": [{"protocol": "connected"}]
                                }
                            }
                        },
                    }
                ]
            }
        },
    )

    def _check_bgp_dampening_dampened():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast 10.10.10.10/32 json"))
        expected = {
            "paths": [
                {
                    "valid": True,
                    "dampeningSuppressed": True,
                    "nexthops": [
                        {
                            "hostname": "r2",
                            "accessible": True,
                        }
                    ],
                }
            ],
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _check_bgp_dampening_dampened,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "10.10.10.10/32 is not flagged as dampened entry"

    ####
    # Check if the route becomes non-dampened again after some time.
    ####
    def _check_bgp_dampening_undampened():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast 10.10.10.10/32 json"))
        expected = {
            "paths": [
                {
                    "valid": True,
                    "dampeningHistoryEntry": None,
                    "dampeningSuppressed": None,
                    "nexthops": [
                        {
                            "hostname": "r2",
                            "accessible": True,
                        }
                    ],
                }
            ],
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _check_bgp_dampening_undampened,
    )
    _, result = topotest.run_and_expect(test_func, None, count=120, wait=10)
    assert result is None, "10.10.10.10/32 is flagged as history/dampened"


def test_bgp_dampening_clear_counts_in_aggregate():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def _route(expected_path, aggregated):
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast json"))
        expected = {
            "routes": {
                "10.10.10.10/32": [expected_path],
                "10.10.10.0/24": [{"valid": True}] if aggregated else None,
            }
        }
        return topotest.json_cmp(output, expected)

    def _expect(expected_path, aggregated, message):
        test_func = functools.partial(_route, expected_path, aggregated)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, message

    step("Aggregate 10.10.10.0/24 on r1: 10.10.10.10/32 counts")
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
                                    "aggregate": [{"prefix": "10.10.10.0/24"}]
                                }
                            }
                        },
                    }
                ]
            }
        },
    )
    _expect({"valid": True}, True, "10.10.10.0/24 is not aggregated")

    step("Withdraw 10.10.10.10/32: a history entry, the aggregate goes")
    edit_ok(
        r2,
        "delete",
        "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp/address-family",
    )
    _expect(
        {"history": True},
        False,
        "10.10.10.10/32 is no history entry or still aggregated",
    )

    step("Announce 10.10.10.10/32 again: suppressed, not aggregated")
    edit_ok(
        r2,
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
                                    "redistribute": [{"protocol": "connected"}]
                                }
                            }
                        },
                    }
                ]
            }
        },
    )
    _expect(
        {"valid": True, "damped": True},
        False,
        "10.10.10.10/32 is not suppressed or still aggregated",
    )

    step("Clear the dampening of 10.10.10.10/32: selected and aggregated")
    r1.vtysh_cmd("clear ip bgp dampening 10.10.10.10/32")
    _expect(
        {"valid": True, "bestpath": True, "damped": None},
        True,
        "10.10.10.10/32 is not selected and aggregated after its dampening was cleared",
    )


def test_bgp_show_neighbor_dampening_parameters():
    "The show command of one neighbor, at the view node, finds it in the default instance."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    command = "show ip bgp neighbors 192.168.1.2 dampening parameters json"
    output = r1.vtysh_cmd(command)
    assert output.strip(), "'{}' printed nothing".format(command)
    assert json.loads(output).get("addressFamily") == "IPv4 Unicast", output


def test_bgp_debug_updates_out_peer_counts_its_group():
    "Debugging the outbound updates of a peer covers the update group it is in."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    log = "cat {}/bgpd.log".format(r1.gearlogdir)
    at = len(r1.run(log))

    step("Debug the outbound updates of 192.168.1.2, then withdraw what r1 sent it")
    r1.vtysh_cmd("debug bgp updates out 192.168.1.2")
    edit_ok(
        r2,
        "delete",
        "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp/address-family",
    )

    def _group_logged():
        return re.search(r"u\d+:s\d+ send UPDATE", r1.run(log)[at:]) is not None

    _, result = topotest.run_and_expect(_group_logged, True, count=30, wait=1)
    r1.vtysh_cmd("no debug bgp updates out 192.168.1.2")
    edit_ok(
        r2,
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
                                    "redistribute": [{"protocol": "connected"}]
                                }
                            }
                        },
                    }
                ]
            }
        },
    )
    assert result, "r1 logged no update of the update group of 192.168.1.2"


def test_bgp_dampening_clear_every_form():
    "Each form of the clear command, at the enable node, clears the default instance."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    redistribute = {
        "frr-services:services": {
            "l3vpn": [
                {
                    "name": "default",
                    "frr-bgp:bgp": {
                        "address-family": {
                            "ipv4-unicast": {
                                "redistribute": [{"protocol": "connected"}]
                            }
                        }
                    },
                }
            ]
        }
    }

    def _route(expected_path):
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast 10.10.10.10/32 json"))
        return topotest.json_cmp(output, {"paths": [expected_path]})

    def _expect(expected_path, message):
        test_func = functools.partial(_route, expected_path)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, message

    for command in (
        "clear ip bgp dampening",
        "clear ip bgp dampening 10.10.10.10",
        "clear ip bgp dampening 10.10.10.10 255.255.255.255",
    ):
        step("Flap 10.10.10.10/32 until r1 suppresses it")
        edit_ok(
            r2,
            "delete",
            "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp/address-family",
        )
        _expect({"dampeningHistoryEntry": True}, "10.10.10.10/32 is no history entry")
        edit_ok(r2, "merge", "/frr-services:services", redistribute)
        _expect(
            {"valid": True, "dampeningSuppressed": True},
            "10.10.10.10/32 is not suppressed",
        )

        step("'{}': 10.10.10.10/32 selected again".format(command))
        output = r1.vtysh_cmd(command)
        assert not output.strip(), "'{}' failed: {}".format(command, output)
        _expect(
            {
                "valid": True,
                "bestpath": {"overall": True},
                "dampeningSuppressed": None,
                "dampeningHistoryEntry": None,
            },
            "10.10.10.10/32 is not selected after '{}'".format(command),
        )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
