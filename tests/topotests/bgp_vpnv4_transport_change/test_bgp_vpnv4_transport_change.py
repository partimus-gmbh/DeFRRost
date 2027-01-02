#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A PE changes how its VPN route is reached, from an MPLS label to an SRv6 L3
service and back, in one UPDATE each and without a withdrawal: the same RD,
prefix, peer and route target. It is one route of one peer, so the VRF of r1
that imports it has one path of it, the one of the last UPDATE. A path of
the transport before would keep forwarding into a label or a SID that the
PE has taken back.

With a SID the import is valid while r1 reaches the SID, by its locator or by
a default route where next hops may resolve by one.

r1 runs bgpd with the tenant vrf1, which imports 65001:1. The other PE is
the host pe2 with the speaker lib/bgp_vpn_inject.py: bgpd's model has no
SRv6 locator, so no FRR router can send the route with a SID.
"""

import functools
import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

PREFIX = "198.51.100.0/24"
# what lib/bgp_vpn_inject.py sends, and the locator of it
SID = "2001:db8:1::"
LOCATOR = SID + "/64"
TRACKING = vrf_xpath("default", "/frr-router:router/next-hop-tracking")
LEAF = "ipv6-resolve-via-default"
SPEAKER = {"process": None}


def build_topo(tgen):
    "r1 and the host pe2 on s1."
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    tgen.add_host("pe2", "10.0.0.2/24", "via 10.0.0.1")
    switch.add_link(tgen.gears["pe2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add vrf1 type vrf table 10 && ip link set vrf1 up")
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()

    pe2 = tgen.gears["pe2"]
    logfile = os.path.join(pe2.logdir, "pe2", "bgp_vpn_inject.log")
    os.makedirs(os.path.dirname(logfile), exist_ok=True)
    SPEAKER["process"] = pe2.popen(
        [
            "python3",
            os.path.join(CWD, "../lib/bgp_vpn_inject.py"),
            "10.0.0.2",
            "10.0.0.1",
            "65001",
        ],
        stdin=subprocess.PIPE,
        stdout=open(logfile, "a"),
        stderr=subprocess.STDOUT,
        universal_newlines=True,
    )


def teardown_module(_mod):
    process = SPEAKER["process"]
    if process is not None:
        process.terminate()
        process.wait()
    get_topogen().stop_topology()


def send(**route):
    "One UPDATE of the route PREFIX."
    process = SPEAKER["process"]
    process.stdin.write(json.dumps(dict(prefix=PREFIX, **route)) + "\n")
    process.stdin.flush()


def transport(path):
    return "srv6" if "remoteSid" in path else "mpls"


def vpn_transports(r1):
    "The transports of the paths of the route in r1's VPN table, sorted."
    out = r1.vtysh_cmd("show bgp ipv4 vpn %s json" % PREFIX, isjson=True)
    return sorted(
        transport(path) for table in out.values() for path in table.get("paths", [])
    )


def vrf_transports(r1):
    "The transports of the paths of the route in vrf1, sorted."
    out = r1.vtysh_cmd("show bgp vrf vrf1 ipv4 unicast %s json" % PREFIX, isjson=True)
    return sorted(transport(path) for path in out.get("paths", []))


def wait_for(read, expected):
    "What read returns, once it is expected or the wait is over."
    r1 = get_topogen().gears["r1"]
    _, result = topotest.run_and_expect(
        functools.partial(read, r1), expected, count=60, wait=1
    )
    return result


@pytest.mark.parametrize("word", ["mpls", "srv6", "mpls"])
def test_transport(word):
    "The route in one UPDATE with another transport: the VRF has that path alone."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    send(transport=word)
    received = wait_for(vpn_transports, [word])
    assert received == [word], "r1's VPN table has not the route sent last"
    imported = wait_for(vrf_transports, [word])
    assert imported == [word], "vrf1 has other paths than the route sent last"


def vrf_valid(r1):
    "Whether each path of the route in vrf1 is valid."
    out = r1.vtysh_cmd("show bgp vrf vrf1 ipv4 unicast %s json" % PREFIX, isjson=True)
    return [bool(path.get("valid")) for path in out.get("paths", [])]


def sid_answer(r1):
    "Whether the entry of the SID among bgpd's next hops is valid, None without one."
    out = r1.vtysh_cmd("show bgp nexthop json", isjson=True)
    return out.get("ipv6", {}).get(SID, {}).get("valid")


@pytest.fixture
def sid_import():
    "r1, with the route and its SID in vrf1. The routes to the SID go afterwards."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd("ip -6 route del default")
    send(transport="srv6")
    assert wait_for(vrf_transports, ["srv6"]) == ["srv6"], "no import with the SID"
    assert wait_for(vrf_valid, [False]) == [False], "valid without a route to the SID"
    yield r1
    for prefix in (LOCATOR, "default"):
        r1.cmd("ip -6 route del %s dev r1-eth0" % prefix)


def test_sid_by_locator(sid_import):
    """The packets go to the SID, so the import is valid while r1 has a route to
    that, whatever the next hop of the route is: here the PE's IPv4 address."""
    r1 = sid_import
    assert wait_for(sid_answer, False) is False, "the entry of the SID is not shown"
    r1.cmd_raises("ip -6 route add %s dev r1-eth0" % LOCATOR)
    assert wait_for(vrf_valid, [True]) == [True], "not valid, r1 reaches the SID"
    assert wait_for(sid_answer, True) is True, "the entry of the SID is not valid"
    r1.cmd_raises("ip -6 route del %s dev r1-eth0" % LOCATOR)
    assert wait_for(vrf_valid, [False]) == [
        False
    ], "valid, the route to the SID is gone"


@pytest.fixture(params=[None, True, False], ids=["unset", "true", "false"])
def allowed(request, sid_import):
    "The value of ipv6-resolve-via-default in the default VRF, None for unset."
    if request.param is not None:
        data = {"frr-router:next-hop-tracking": {LEAF: request.param}}
        edit_ok(sid_import, "merge", TRACKING, data)
    yield request.param
    if request.param is not None:
        edit_ok(sid_import, "delete", TRACKING + "/" + LEAF)


def test_sid_by_default_route(sid_import, allowed):
    """A default route leads to the SID where next hops may resolve by one: unset,
    as here with the profile traditional, or true, and not with false."""
    r1 = sid_import
    r1.cmd_raises("ip -6 route add default dev r1-eth0")
    # with false nothing changes, so the wait is for zebra
    routed = functools.partial(topotest.router_json_cmp, r1)
    _, missing = topotest.run_and_expect(
        functools.partial(routed, "show ipv6 route ::/0 json", {"::/0": [{}]}), None
    )
    assert missing is None, "zebra has not the default route"
    due = [allowed is not False]
    assert wait_for(vrf_valid, due) == due, "the default route is not taken as due"
    # and a longer route counts in each case
    r1.cmd_raises("ip -6 route add %s dev r1-eth0" % LOCATOR)
    assert wait_for(vrf_valid, [True]) == [True], "not valid, r1 has the locator"


def test_withdrawn():
    "The route withdrawn: no path of it is left in the VRF."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    send(withdraw=True)
    assert wait_for(vpn_transports, []) == [], "r1's VPN table keeps the route"
    assert wait_for(vrf_transports, []) == [], "vrf1 keeps the route"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
