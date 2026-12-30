#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The next hop of an EVPN route is the end of its tunnel, also for a neighbor
that takes a link-local next hop alone.

    h1 --- r1 === IPv6 underlay === r2 --- h2

r1 and r2 have IPv6 VTEPs and an iBGP session with the link-local next hop
capability on at both ends. Each has one host in VNI 101.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

VTEPS = {"r1": "fd00:100::1", "r2": "fd00:100::2"}
PEERS = {"r1": "r2", "r2": "r1"}
HOSTS = {"h1": "10.101.0.1", "h2": "10.101.0.2"}


def build_topo(tgen):
    for name in VTEPS:
        tgen.add_router(name)
    for name, address in HOSTS.items():
        tgen.add_host(name, "{}/24".format(address), "via 10.101.0.254")
    for index, ends in enumerate((("r1", "r2"), ("r1", "h1"), ("r2", "h2"))):
        switch = tgen.add_switch("s{}".format(index + 1))
        for end in ends:
            switch.add_link(tgen.gears[end])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for name, vtep in VTEPS.items():
        router = tgen.gears[name]
        for command in (
            "ip link add bridge-101 type bridge stp_state 0",
            "ip link add vxlan-101 type vxlan id 101 dstport 4789"
            " dev {}-eth0 local {} nolearning".format(name, vtep),
            "ip link set vxlan-101 master bridge-101",
            "ip link set vxlan-101 type bridge_slave learning off",
            "ip link set {}-eth1 master bridge-101".format(name),
            "ip link set {}-eth1 up".format(name),
            "ip link set vxlan-101 up",
            "ip link set bridge-101 up",
        ):
            router.cmd_raises(command)
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])

    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


@pytest.fixture(name="tgen")
def fixture_tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def test_the_configuration_loads(tgen):
    for router in tgen.routers().values():
        config_loads_ok(router)


def test_the_capability_is_on_at_both_ends(tgen):
    for name, peer in PEERS.items():
        expected = {
            VTEPS[peer]: {
                "bgpState": "Established",
                "neighborCapabilities": {
                    "linkLocalNextHop": {"advertised": True, "received": True}
                },
            }
        }
        check = functools.partial(
            topotest.router_json_cmp,
            tgen.gears[name],
            "show bgp neighbors {} json".format(VTEPS[peer]),
            expected,
        )
        _, result = topotest.run_and_expect(check, None, count=60, wait=1)
        assert result is None, "{}: the session to {}".format(name, peer)


def next_hops(router, peer):
    "The next hops of the inclusive multicast routes that the neighbor sent."
    found = []
    output = router.vtysh_cmd(
        "show bgp l2vpn evpn route type multicast json", isjson=True
    )
    for table in output.values():
        if not isinstance(table, dict):
            continue
        for route in table.values():
            if not isinstance(route, dict):
                continue
            for paths in route.get("paths", []):
                for path in paths if isinstance(paths, list) else [paths]:
                    if path.get("peerId") == VTEPS[peer]:
                        found += [hop["ip"] for hop in path["nexthops"]]
    return found


def test_the_receiver_has_the_vtep_as_next_hop(tgen):
    for name, peer in PEERS.items():
        check = functools.partial(next_hops, tgen.gears[name], peer)
        _, result = topotest.run_and_expect(check, [VTEPS[peer]], count=60, wait=1)
        assert result == [VTEPS[peer]], "{}: the routes of {}".format(name, peer)


def test_the_hosts_reach_each_other(tgen):
    def ping():
        output = tgen.gears["h1"].run("ping -c 1 -W 1 {}".format(HOSTS["h2"]))
        return " 0% packet loss" in output

    _, result = topotest.run_and_expect(ping, True, count=60, wait=1)
    assert result, "h1 gets no answer from h2"


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
