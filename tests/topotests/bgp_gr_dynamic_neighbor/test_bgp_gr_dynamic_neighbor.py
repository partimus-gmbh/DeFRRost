#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Graceful restart of a dynamic neighbor: the helper knows the restarting
speaker only through a listen range.

Topology:

    +----+   192.168.255.0/24   +----+
    | r1 |----------------------| r2 |
    +----+                      +----+
    AS 65001                    AS 65002
    neighbor 192.168.255.2      bgp listen range 192.168.255.0/24
    restart-time 300            peer-group PG

Scenario:
  1. r2 makes the dynamic neighbor 192.168.255.1 and learns 172.16.255.1/32.
  2. bgpd of r1 is killed. r2 keeps the dynamic neighbor and the route as
     stale (graceful restart helper).
  3. bgpd of r1 starts again and connects to r2 well within the restart
     time of 300 s. r2 takes the connection into the waiting dynamic
     neighbor: the same neighbor is established a second time, the route
     is no longer stale and was never flushed.
"""

import os
import signal
import sys
import json
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import (
    step,
    start_router_daemons,
)

pytestmark = [pytest.mark.bgpd]

PREFIX = "172.16.255.1/32"


def build_topo(tgen):
    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for _, (rname, router) in enumerate(tgen.routers().items(), 1):
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            extra_daemons=[("bgpd", "--model")],
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _show_json(router, command):
    """The parsed output of command; a failed or empty show fails the test."""
    output = router.vtysh_cmd(command)
    assert output.strip(), "'{}' on {} printed nothing".format(command, router.name)
    return json.loads(output)


def _dynamic_neighbor(r2, established, dropped):
    output = _show_json(r2, "show bgp ipv4 neighbors 192.168.255.1 json")
    expected = {
        "192.168.255.1": {
            "bgpState": "Established",
            "peerGroup": "PG",
            "peerSubnetRangeGroup": "192.168.255.0/24",
            "connectionsEstablished": established,
            "connectionsDropped": dropped,
            "addressFamilyInfo": {"ipv4Unicast": {"acceptedPrefixCounter": 1}},
        }
    }
    return topotest.json_cmp(output, expected)


def _dynamic_neighbor_waits(r2):
    output = _show_json(r2, "show bgp ipv4 neighbors 192.168.255.1 json")
    if "192.168.255.1" not in output:
        return "the dynamic neighbor is gone: {}".format(output)
    state = output["192.168.255.1"].get("bgpState")
    if state is None or state == "Established":
        return "the dynamic neighbor is in state {}".format(state)
    return None


def _route(r2, stale):
    output = _show_json(r2, "show bgp ipv4 unicast {} json".format(PREFIX))
    expected = {"prefix": PREFIX, "paths": [{"valid": True, "stale": stale}]}
    return topotest.json_cmp(output, expected)


def test_bgp_gr_dynamic_neighbor():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("r2 makes the dynamic neighbor 192.168.255.1 and learns the route")
    test_func = functools.partial(_dynamic_neighbor, r2, 1, 0)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "No dynamic neighbor established on r2: {}".format(result)
    test_func = functools.partial(_route, r2, None)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "The route is not on r2 or stale: {}".format(result)

    step("Kill bgpd on r1")
    r1.vtysh_cmd("write memory")
    r1.signal_locked_pidfile("/var/run/frr/bgpd.pid", signal.SIGKILL)
    r1.run("rm -f /var/run/frr/bgpd.pid /var/run/frr/bgpd.vty")

    step("r2 keeps the waiting dynamic neighbor and the route as stale")
    test_func = functools.partial(_dynamic_neighbor_waits, r2)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2 did not keep the dynamic neighbor: {}".format(result)
    test_func = functools.partial(_route, r2, True)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2 did not keep the route as stale: {}".format(result)

    step("Start bgpd on r1 again")
    start_router_daemons(tgen, "r1", ["bgpd"])
    # unified configuration: bgpd learns it again from vtysh
    r1.run("vtysh -b -f /etc/frr/frr.conf >/dev/null 2>&1 || true")

    step("r2 takes the reconnect into the same dynamic neighbor, within 90 s")
    test_func = functools.partial(_dynamic_neighbor, r2, 2, 1)
    _, result = topotest.run_and_expect(test_func, None, count=90, wait=1)
    assert (
        result is None
    ), "r2 did not take the reconnect into the waiting neighbor: {}".format(result)

    step("The route on r2 is no longer stale")
    test_func = functools.partial(_route, r2, None)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "The route on r2 stays stale or is gone: {}".format(result)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
