#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A summary that needs one MED (matching-med-only) comes back when the last
route with another MED leaves its VRF.

vrf1 and vrf2 of r1 mirror each other. vrf1 has the network 10.2.0.0/24 with
no MED, which counts as 0, and the summary-only aggregate 10.0.0.0/8. A PE
(lib/bgp_vpn_inject.py) sends 10.1.1.0/24 with the MED 100. While vrf1 imports
it there is no summary, and 10.2.0.0/24 is not suppressed. The PE then takes
the route away, or gives it the route target of vrf2 instead.

In the second case the move comes back to vrf1: vrf2 makes 10.1.0.0/16 of its
new import, with no MED, and vrf1 imports that. bgpd goes through the VRFs in
the order they were made. So vrf1 loses the MED of 100 before 10.1.0.0/16
arrives. For 20.0.0.0/8 the VRFs have changed places: vrf2 gets 20.1.0.0/16
of vrf1 while it still has 20.1.1.0/24. The end is the same for both.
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
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

SPEAKER = {"process": None}
# the locator of the PE's SID, no packet is sent
LOCATOR = "2001:db8:1::/64"

# per half: the VRF with the summary, the other one, the first octet of the
# prefixes and the route target that each VRF imports
HALVES = [("vrf1", "vrf2", 10, 101, 102), ("vrf2", "vrf1", 20, 102, 101)]
HALF = pytest.mark.parametrize(
    "home, other, net, target, other_target",
    HALVES,
    ids=["loses_it_first", "gets_the_other_summary_first"],
)


def build_topo(tgen):
    "r1 and the host pe2 on s1."
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    tgen.add_host("pe2", "10.255.0.2/24", "via 10.255.0.1")
    switch.add_link(tgen.gears["pe2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for number, vrf in enumerate(["vrf1", "vrf2"], 11):
        r1.cmd_raises("ip link add %s type vrf table %d" % (vrf, number))
        r1.cmd_raises("ip link set %s up" % vrf)
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), ["zebra", ("bgpd", "--model")])
    tgen.start_router()
    r1.cmd_raises("ip -6 route add blackhole %s" % LOCATOR)

    pe2 = tgen.gears["pe2"]
    logfile = os.path.join(pe2.logdir, "pe2", "bgp_vpn_inject.log")
    os.makedirs(os.path.dirname(logfile), exist_ok=True)
    SPEAKER["process"] = pe2.popen(
        [
            "python3",
            os.path.join(CWD, "../lib/bgp_vpn_inject.py"),
            "10.255.0.2",
            "10.255.0.1",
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


def send(net, **route):
    """
    One UPDATE of the PE's route of the half net. With a SID and not a label:
    an import is valid if its SID is reachable, no LSP is needed.
    """
    route = dict(prefix="%d.1.1.0/24" % net, med=100, transport="srv6", **route)
    process = SPEAKER["process"]
    process.stdin.write(json.dumps(route) + "\n")
    process.stdin.flush()


def routes(vrf, net):
    "The prefixes of vrf in the half net, and whether each one is suppressed."
    r1 = get_topogen().gears["r1"]
    out = r1.vtysh_cmd("show bgp vrf %s ipv4 unicast json" % vrf, isjson=True)
    return {
        prefix: any("suppressed" in path for path in paths)
        for prefix, paths in out.get("routes", {}).items()
        if prefix.startswith("%d." % net)
    }


def assert_routes(vrf, net, expected, what):
    _, result = topotest.run_and_expect(
        functools.partial(routes, vrf, net), expected, count=60, wait=1
    )
    assert result == expected, what


def assert_no_summary(home, other, net, target):
    "The PE's route is in home and stops the summary there."
    send(net, targets=[target])
    assert_routes(
        home,
        net,
        {"%d.1.1.0/24" % net: False, "%d.2.0.0/24" % net: False},
        "%s has not its network and the PE's route, both free" % home,
    )
    assert_routes(
        other,
        net,
        {"%d.2.0.0/24" % net: False},
        "%s has not the network of %s" % (other, home),
    )


@HALF
def test_withdrawn(home, other, net, target, other_target):
    "The PE withdraws the route: the summary is there and suppresses the network."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    assert_no_summary(home, other, net, target)
    send(net, withdraw=True)
    assert_routes(
        home,
        net,
        {"%d.0.0.0/8" % net: False, "%d.2.0.0/24" % net: True},
        "%s has not its summary alone after the withdrawal" % home,
    )
    assert_routes(
        other,
        net,
        {"%d.0.0.0/8" % net: False},
        "%s has not the summary of %s alone" % (other, home),
    )


@HALF
def test_moved(home, other, net, target, other_target):
    "The PE's route moves to the other VRF, whose summary home imports."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    assert_no_summary(home, other, net, target)
    send(net, targets=[other_target])
    assert_routes(
        home,
        net,
        {
            "%d.0.0.0/8" % net: False,
            "%d.1.0.0/16" % net: True,
            "%d.2.0.0/24" % net: True,
        },
        "%s has not its summary, with what it covers suppressed" % home,
    )
    assert_routes(
        other,
        net,
        {
            "%d.0.0.0/8" % net: False,
            "%d.1.0.0/16" % net: False,
            "%d.1.1.0/24" % net: False,
        },
        "%s has not the PE's route and the summary of %s" % (other, home),
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
