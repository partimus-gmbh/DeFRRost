#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What an import takes from its source changes, the route does not: the VRF of
the instance an accept-own route belongs to, a device, the mark of a route
that is long-lived stale.

inputs_lib.py has the topology.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from bgp_vpnv4_import_inputs.inputs_lib import (
    absent,
    add_vrf,
    build_topo,
    converged,
    imported,
    network,
    show,
    start,
    vpn_paths,
    vrf_paths,
    wait_for,
)
from lib import topotest
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

STALE_PEER = "192.168.0.5"


@pytest.fixture(scope="module")
def tgen(request):
    "The topology of inputs_lib.py, converged."
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen(build_topo, request.module.__name__)
    if not tgen.hasmpls:
        pytest.skip("MPLS is not available")
    start(tgen)
    converged(tgen)
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def pe1(tgen):
    "The router all is about. One failed case does not skip the next."
    return tgen.gears["pe1"]


def invalid(router, vrf, prefix):
    "None when vrf has no valid path of prefix."
    valid = [path for path in vrf_paths(router, vrf, prefix) if path.get("valid")]
    return valid or None


def test_accept_own_source_vrf_goes(pe1):
    """exa sends a route with the RD of own, which accept-own admits: its
    imports have own as their source. The VRF of own is deleted."""
    wait_for(lambda: imported(pe1, "t-plain", "10.6.0.0/24"), "no import")
    pe1.cmd_raises("ip link del own")
    try:
        wait_for(
            lambda: invalid(pe1, "t-plain", "10.6.0.0/24"),
            "a valid import whose source has no VRF",
        )
        assert vpn_paths(pe1, "65001:30", "10.6.0.0/24"), "exa still sends the route"
        wait_for(
            lambda: absent(pe1, "t-plain", "10.6.0.0/24"),
            "an import whose source has no VRF",
        )
    finally:
        add_vrf(pe1, "own", 1005)


def test_accept_own_source_vrf_returns(pe1):
    "The VRF of own is deleted and made again."
    wait_for(lambda: imported(pe1, "t-plain", "10.6.0.0/24"), "no import")
    pe1.cmd_raises("ip link del own")
    try:
        wait_for(
            lambda: invalid(pe1, "t-plain", "10.6.0.0/24"),
            "a valid import whose source has no VRF",
        )
    finally:
        add_vrf(pe1, "own", 1005)
    wait_for(
        lambda: imported(pe1, "t-plain", "10.6.0.0/24"),
        "no import after the VRF of its source came back",
    )


def test_import_while_loopback_is_down(pe1):
    """The loopback of the default VRF carries no traffic of an import from
    pe2: a route that comes while it is down is imported as any other."""
    pe2 = pe1.tgen.gears["pe2"]
    pe1.cmd_raises("ip link set lo down")
    try:

        def down():
            state = show(pe1, "show interface lo json")["lo"]["administrativeStatus"]
            return None if state == "down" else state

        wait_for(down, "lo is not down")
        network(pe2, "cust", "10.7.0.0/24")
        wait_for(
            lambda: None if vrf_paths(pe1, "t-plain", "10.7.0.0/24") else "no path",
            "no import",
        )
        wait_for(
            lambda: imported(pe1, "t-plain", "10.7.0.0/24"),
            "an import is invalid while the loopback is down",
        )
    finally:
        pe1.cmd_raises("ip link set lo up")
        network(pe2, "cust", "10.7.0.0/24", False)


def test_import_after_loopback_is_up_again(pe1):
    "The same route, imported while the loopback was down, once it is up."
    pe2 = pe1.tgen.gears["pe2"]
    pe1.cmd_raises("ip link set lo down")
    try:
        network(pe2, "cust", "10.8.0.0/24")
        wait_for(
            lambda: None if vrf_paths(pe1, "t-plain", "10.8.0.0/24") else "no path",
            "no import",
        )
        pe1.cmd_raises("ip link set lo up")

        def up():
            state = show(pe1, "show interface lo json")["lo"]["administrativeStatus"]
            return None if state == "up" else state

        wait_for(up, "lo is not up")
        wait_for(
            lambda: imported(pe1, "t-plain", "10.8.0.0/24"),
            "an import is invalid after the loopback came up",
        )
    finally:
        pe1.cmd_raises("ip link set lo up")
        network(pe2, "cust", "10.8.0.0/24", False)


@pytest.fixture(scope="module")
def stale(tgen):
    """stale_peer.py sent 10.11.0.0/24 and 10.12.0.0/24 and was killed: pe1
    keeps them, long-lived stale. pe3 sends the second one too, with a
    longer AS path: that of stale_peer.py is empty."""
    pe1, ce1 = tgen.gears["pe1"], tgen.gears["ce1"]
    script = os.path.join(CWD, "stale_peer.py")
    path = os.path.join(tgen.logdir, "pe2", "stale_peer.log")
    with open(path, "w", encoding="utf-8") as output:
        peer = tgen.gears["pe2"].popen(
            ["python3", script, STALE_PEER, "192.168.0.1", "65003"],
            stdin=subprocess.PIPE,
            stderr=output,
            universal_newlines=True,
        )
    try:
        for prefix in ("10.11.0.0/24", "10.12.0.0/24"):
            # the target of red, and one of every t-*
            line = json.dumps({"prefix": prefix, "targets": [5, 9]}) + "\n"
            peer.stdin.write(line)
        peer.stdin.flush()
        wait_for(lambda: best_hop(pe1, "10.12.0.0/24", STALE_PEER), "it is not best")
        wait_for(
            lambda: None if show(ce1, "show ip bgp 10.11.0.0/24 json") else "no route",
            "ce1 has no route of it",
        )
    finally:
        peer.kill()
        peer.wait()

    def marked():
        for prefix in ("10.11.0.0/24", "10.12.0.0/24"):
            paths = vpn_paths(pe1, "65001:1", prefix)
            if not paths or "llgr-stale" not in community(paths[0]):
                return paths or "no path"
        return None

    wait_for(marked, "the VPN routes are not marked")


def community(path):
    "The communities of path, as text."
    return path.get("community", {}).get("string", "")


def best_hop(router, prefix, hop):
    "None when the best path of prefix in red has this next hop."
    for path in vrf_paths(router, "red", prefix):
        if path.get("bestpath", {}).get("overall"):
            got = path["nexthops"][0]["ip"]
            return None if got == hop else got
    return "no best path"


@pytest.mark.parametrize("vrf", ["t-plain", "t-other", "t-lp", "red"])
def test_import_is_marked_stale(pe1, stale, vrf):
    "The import of a route that is long-lived stale says so."

    def check():
        paths = vrf_paths(pe1, vrf, "10.11.0.0/24")
        if len(paths) != 1:
            return "%d paths" % len(paths)
        return None if "llgr-stale" in community(paths[0]) else paths[0]

    wait_for(check, "the import has no LLGR_STALE")


def test_fresh_route_is_preferred(pe1, stale):
    "red prefers the route of pe3 to the stale one."
    wait_for(
        lambda: best_hop(pe1, "10.12.0.0/24", "192.168.0.3"),
        "red forwards by a stale route",
    )


def test_customer_loses_stale_route(pe1, stale):
    "ce1 knows no long-lived stale routes: it must not keep one."
    ce1 = pe1.tgen.gears["ce1"]
    wait_for(
        lambda: show(ce1, "show ip bgp 10.11.0.0/24 json") or None,
        "a customer without the capability has a stale route",
    )


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
