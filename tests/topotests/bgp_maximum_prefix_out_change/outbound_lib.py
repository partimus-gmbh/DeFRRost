#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The topology of the suites of the limit of routes a neighbor gets.

    [h3] --- r1-eth1 [r1] r1-eth0 --- [r2]

h3 is a BGP speaker of the test and holds an address in the first of the two
prefixes per family it announces to r1. r1 sends r2 two routes of a family at
most (advertised-prefix-limit).
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.bgp_feed import Feed, announce
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

R2 = "192.168.1.2"
NEXT_HOP = {"ipv4": "192.168.3.3", "ipv6": "2001:db8:3::3"}
PREFIXES = {
    "ipv4": ["10.1.1.0/24", "10.1.2.0/24"],
    "ipv6": ["2001:db8:a1::/64", "2001:db8:a2::/64"],
}
HOST = {"ipv4": "10.1.1.1", "ipv6": "2001:db8:a1::1"}
FEEDS = {}


def build_topo(tgen):
    "The topology above."
    for name in ("r1", "r2"):
        tgen.add_router(name)
    tgen.add_host("h3", "192.168.3.3/24", "via 192.168.3.1")
    link = tgen.add_switch("s1")
    link.add_link(tgen.gears["r1"])
    link.add_link(tgen.gears["r2"])
    link = tgen.add_switch("s2")
    link.add_link(tgen.gears["r1"])
    link.add_link(tgen.gears["h3"])


def start(name):
    "Start the routers and the speaker."
    tgen = Topogen(build_topo, name)
    tgen.start_topology()
    for router in ("r1", "r2"):
        tgen.gears[router].load_frr_config(
            os.path.join(CWD, router, "frr.conf"), ["zebra", ("bgpd", "--model")]
        )
    tgen.start_router()

    h3 = tgen.gears["h3"]
    for command in (
        "ip addr add 2001:db8:3::3/64 dev h3-eth0 nodad",
        "ip -6 route replace default via 2001:db8:3::1",
        "ip link set lo up",
        "ip addr add %s/32 dev lo" % HOST["ipv4"],
        "ip addr add %s/128 dev lo" % HOST["ipv6"],
    ):
        h3.cmd_raises(command)
    FEEDS["h3"] = Feed(h3, "192.168.3.3", "192.168.3.1", 65003)


def stop():
    "End the speaker and the routers."
    for feed in FEEDS.values():
        feed.stop()
    get_topogen().stop_topology()


def skip_on_failure():
    "The topology, unless a router failed."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def send(family, prefix, number):
    "h3 announces prefix with the community 65003:number."
    FEEDS["h3"].send(
        announce(
            prefix, NEXT_HOP[family], as_path=[65003], communities=[(65003, number)]
        )
    )


def set_limit(router, limit):
    "How many routes of each family r1 sends r2."
    families = {
        family + "-unicast": {"advertised-prefix-limit": limit} for family in PREFIXES
    }
    data = {"neighbor": [{"address": R2, "address-family": families}]}
    edits_ok(
        router,
        [("merge", vrf_xpath("default", "/frr-bgp:bgp"), {"frr-bgp:bgp": data})],
    )


def state(router):
    "Per family, the community of each route r2 has and whether r2 gets there."
    out = {}
    for family, prefixes in PREFIXES.items():
        got = {}
        for prefix in prefixes:
            cmd = "show bgp %s unicast %s json" % (family, prefix)
            paths = json.loads(router.vtysh_cmd(cmd)).get("paths", [])
            if paths:
                got[prefix] = paths[0].get("community", {}).get("string")
        ping = "ping -6" if family == "ipv6" else "ping"
        lines = router.cmd("%s -c 1 -W 1 %s" % (ping, HOST[family]))
        out[family] = {"routes": got, "ping": " 0% packet loss" in lines}
    return out


def wanted(*numbers):
    "The state with the community 65003:number of the first and second route."
    return {
        family: {
            "routes": {p: "65003:%d" % n for p, n in zip(prefixes, numbers)},
            "ping": True,
        }
        for family, prefixes in PREFIXES.items()
    }


def expect_state(router, *numbers):
    "Wait until r2 has these routes and reaches h3's address."
    want = wanted(*numbers)
    _, got = topotest.run_and_expect(lambda: state(router), want, count=30, wait=1)
    assert got == want, "r2 has %s" % got


def announce_all(index, number):
    "h3 announces its prefix of each family at index with this community."
    for family, prefixes in PREFIXES.items():
        send(family, prefixes[index], number)
