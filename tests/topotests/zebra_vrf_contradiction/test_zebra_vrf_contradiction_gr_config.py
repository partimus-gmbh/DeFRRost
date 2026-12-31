#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd with graceful restart ends, its configuration changes, and a new bgpd
starts. zebra keeps the routes of every VRF that asked for it. A VRF for which
the new configuration no longer asks has nobody who would end that, so its old
routes go once the new bgpd has read its configuration, long before the stale
time is over. The other VRFs do not notice.
contradiction_common.py describes the routers.
"""

import json
import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from contradiction_common import (
    BGP_BLUE,
    BGP_RED,
    STATIC_BLUE,
    STATIC_RED,
    build,
    check_routes,
    expect,
    fresh,
)
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.route_watch import RouteWatch
from lib.topotest import expect_within

pytestmark = [pytest.mark.mgmtd, pytest.mark.bgpd]

DAEMONS = ["bgpd", "staticd"]
START = {10: {BGP_RED, STATIC_RED}, 20: {BGP_BLUE, STATIC_BLUE}}
AFTER = {10: {STATIC_RED}, 20: {BGP_BLUE, STATIC_BLUE}}

BGP = "/frr-bgp:bgp"
RESTARTER = {"mode": "restarter", "rib-stale-time": 180}
# from the start of the new bgpd, far below the stale time
SOON = 40


def configured(vrf):
    "The BGP of vrf in r1's file, with graceful restart."
    with open(os.path.join(CWD, "r1/frr.conf"), encoding="utf-8") as conf:
        tree = json.loads(conf.read().split("yang-config json", 1)[1])
    bgp = next(e["frr-bgp:bgp"] for e in tree["frr-vrf:vrf"] if e["name"] == vrf)
    return {**bgp, "graceful-restart": RESTARTER}


def edit_of(vrf, bgp):
    "The edit that gives vrf the BGP bgp, None for none."
    if bgp is None:
        return ("remove", vrf_xpath(vrf, BGP), None)
    return (
        "merge",
        vrf_xpath(vrf),
        {"frr-vrf:vrf": [{"name": vrf, "frr-bgp:bgp": bgp}]},
    )


def configure(node, *edits):
    "One commit, also in the file that the start of a daemon loads."
    edits_ok(node, list(edits))
    node.cmd_raises("vtysh -c 'write memory'")


@pytest.fixture(scope="module")
def topology(request):
    tgen = build(request.module.__name__, DAEMONS)
    node = tgen.gears["r1"]
    expect(check_routes, node, START)
    # r1 runs no OSPF here, and a save keeps a file with lines of such a daemon
    node.cmd_raises(
        "sed -i -e '/^router ospf/,/^!/d' -e '/^ ip.* ospf/d' /etc/frr/frr.conf"
    )
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def r1(topology):
    "r1 as it started, both tenants with graceful restart."
    node = topology.gears["r1"]
    for vrf in ("RED", "BLUE"):
        edits_ok(node, [edit_of(vrf, None)])
        configure(node, edit_of(vrf, configured(vrf)))
    fresh(node, DAEMONS, START)
    return node


@pytest.fixture
def blue(r1):
    "The changes of BLUE's routes from now on."
    watch = RouteWatch(r1)
    yield watch
    watch.stop()


def bgpd_ends(node, sig):
    if sig == signal.SIGKILL:
        node.killDaemons(["bgpd"])
        return
    bgpd = node.claim_locked_pidfile("/var/run/frr/bgpd.pid")
    assert bgpd is not None, "bgpd does not run"
    try:
        assert bgpd.signal(sig), "bgpd has exited"
        expect(lambda: "bgpd runs" if bgpd.running() else None)
    finally:
        bgpd.close()
    node.cmd_raises("rm -f /var/run/frr/bgpd.pid /var/run/frr/bgpd.vty")


def check_neighbor(node, vrf, address):
    "The neighbor of vrf is up and bgpd has a route of it."
    out = json.loads(node.vtysh_cmd("show bgp vrf %s ipv4 unicast summary json" % vrf))
    peer = out.get("peers", {}).get(address, {})
    if peer.get("state") == "Established" and peer.get("pfxRcd"):
        return None
    return "%s of VRF %s: %s" % (address, vrf, peer)


def bgpd_starts(node, blue):
    """The new bgpd takes BLUE over without a gap, and RED's route of the bgpd
    before goes soon."""
    node.startDaemons(["bgpd"])
    expect_within(
        lambda: check_routes(node, AFTER), None, SOON, "RED's old route is gone"
    )
    expect(check_neighbor, node, "BLUE", "10.2.0.2")
    expect(check_routes, node, AFTER)
    gone = [line for line in blue.changes(BGP_BLUE) if line.startswith("Deleted")]
    assert gone == [], gone


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGKILL], ids=["term", "kill"])
def test_the_instance_is_removed_while_bgpd_is_away(r1, blue, sig):
    "RED has no BGP any more. With a BGP of its own again it gets its route."
    bgpd_ends(r1, sig)
    configure(r1, edit_of("RED", None))
    expect(check_routes, r1, START, count=10)
    bgpd_starts(r1, blue)

    configure(r1, edit_of("RED", configured("RED")))
    expect(check_routes, r1, START)


@pytest.mark.parametrize("mode", ["disable", None], ids=["off", "unset"])
def test_graceful_restart_is_removed_while_bgpd_is_away(r1, blue, mode):
    "RED has a BGP without graceful restart, and without its neighbor."
    bgp = configured("RED")
    del bgp["neighbor"], bgp["graceful-restart"]
    if mode:
        bgp["graceful-restart"] = {"mode": mode}
    bgpd_ends(r1, signal.SIGKILL)
    configure(r1, edit_of("RED", None), edit_of("RED", bgp))
    expect(check_routes, r1, START, count=10)
    bgpd_starts(r1, blue)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
