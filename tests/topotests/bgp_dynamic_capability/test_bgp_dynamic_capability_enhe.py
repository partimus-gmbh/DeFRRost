#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2024 by
# Donatas Abraitis <donatas@opensourcerouting.org>
#

"""
Test that the extended nexthop capability enabled on a session with the
dynamic capability resets it once with the Cease "configuration change":
the next hops of every family change with it, which only an OPEN gives.
"""

import os
import sys
import json
import pytest
import functools
import time

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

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
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_dynamic_capability_enhe():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def _bgp_converge():
        output = json.loads(r1.vtysh_cmd("show bgp neighbor 2001:db8::2 json"))
        expected = {
            "2001:db8::2": {
                "bgpState": "Established",
                "localRole": "undefined",
                "remoteRole": "undefined",
                "neighborCapabilities": {
                    "dynamic": "advertisedAndReceived",
                    "extendedNexthop": "received",
                },
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_converge,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't converge"

    def _bgp_check_nexthop():
        output = json.loads(r1.vtysh_cmd("show ip route 10.10.10.10/32 json"))
        expected = {
            "10.10.10.10/32": [
                {
                    "protocol": "bgp",
                    "selected": True,
                    "installed": True,
                    "nexthops": [
                        {
                            "fib": True,
                            "ip": "192.168.1.2",
                            "afi": "ipv4",
                            "interfaceName": "r1-eth0",
                            "active": True,
                        },
                    ],
                }
            ]
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_check_nexthop,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't see 10.10.10.10/32 with IPv4 only nexthops"

    # Both sessions carry the route with the same next hop, which zebra sees
    # once. Wait for the path of each session, so that the session start,
    # with the collision it may resolve, is over before the change resets
    # the IPv6 session.
    def _bgp_check_paths_of_both_sessions():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast 10.10.10.10/32 json"))
        expected = {
            "paths": [
                {"peer": {"peerId": "192.168.1.2"}},
                {"peer": {"peerId": "2001:db8::2"}},
            ]
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_check_paths_of_both_sessions,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't see 10.10.10.10/32 from both sessions"

    step("Enable ENHE capability")

    # Clear message stats to count the notification the change sends.
    r2.vtysh_cmd("clear bgp 2001:db8::1 message-stats")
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
                            "neighbor": [
                                {
                                    "address": "2001:db8::2",
                                    "capability": {"extended-next-hop": True},
                                }
                            ]
                        },
                    }
                ]
            }
        },
    )

    def _bgp_check_if_session_reset_once():
        output = json.loads(r2.vtysh_cmd("show bgp neighbor 2001:db8::1 json"))
        expected = {
            "2001:db8::1": {
                "bgpState": "Established",
                "lastNotificationReason": "Cease/Other Configuration Change",
                "neighborCapabilities": {
                    "dynamic": "advertisedAndReceived",
                    "extendedNexthop": "advertisedAndReceived",
                    "extendedNexthopFamililesByPeer": {
                        "ipv4Unicast": "recieved",
                    },
                },
                "messageStats": {
                    "notificationsRecv": 1,
                    "capabilityRecv": 0,
                },
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_check_if_session_reset_once,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Session was not reset once after setting ENHE capability"

    def _bgp_check_nexthop_enhe():
        output = json.loads(r1.vtysh_cmd("show ip route 10.10.10.10/32 json"))
        expected = {
            "10.10.10.10/32": [
                {
                    "protocol": "bgp",
                    "selected": True,
                    "installed": True,
                    "nexthops": [
                        {
                            "fib": True,
                            "ip": "192.168.1.2",
                            "afi": "ipv4",
                            "interfaceName": "r1-eth0",
                            "active": True,
                        },
                        {
                            "fib": True,
                            "afi": "ipv6",
                            "interfaceName": "r1-eth0",
                            "active": True,
                        },
                    ],
                }
            ]
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_check_nexthop_enhe,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't see 10.10.10.10/32 with IPv4 only nexthops"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
