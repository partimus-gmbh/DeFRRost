#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An import follows the RD that decides its source. The import of an
accept-own route from the VPN table takes as its source the instance whose
RD the route carries (bgp_lookup_by_rd()) and keeps it in the imported path
(its next hop is reset to this router and resolved in that instance's
VRF). An RD that another instance takes or gives up has the accept-own
paths of the old and the new RD decided again in every importer
(vpn_leak_rd_changed(), both modes), those paths only, so the imported path
has the source a start with the final tree finds.

Topology accept_own/ (as test_bgp_model_vpn_accept_own.py): r1 runs bgpd
--model, base instance AS 65001; r2 (classic) is its route reflector in
IPv4 VPN and sends r1's own VPN routes back with ACCEPT_OWN and the route
targets 65001:101 and 65001:201. RED (VRF red) exports with RD 65001:1 and
route target 65001:101; BLUE (VRF blue) imports 65001:201. The base
instance has a static VPN route 10.99.0.0/24 with RD 65001:9 (a test
route, which the rule of one RD per instance does not compare), so r2
sends it back accept-own under RD 65001:9: BLUE imports it, with no
instance of that RD the source is the base instance.

- RED's RD 65001:1 to 65001:9, and RED exports 10.99.0.0/24 itself (the
  same RD and prefix as the static route):
  BLUE's path of 10.99.0.0/24 has RED as its source (bgpd's next hop VRF on
  a valid path, the next hop VRF of zebra's installed route), as a cold
  start with that tree; back to 65001:1 without the prefix: the base
  instance again.
- A cold start with RED at 65001:9 exporting the prefix: RED as the source.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.bgp_restart_peers import sessions_before, wait_sessions_back
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    SERVICES,
    backend,
    established,
    keeping_default,
    wait_for,
    write_file,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "accept_own"
MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R2 = "10.0.12.2"
# the base instance's static VPN route, sent back accept-own by r2
STATIC_RD = "65001:9"
STATIC_NET = "10.99.0.0/24"
# an address of red0 in the static route's prefix, while RED collides with it
RED_IN_STATIC = "10.99.0.1/24"

INSTANCE = {
    "autonomous-system": 65001,
    "router-id": R1,
    "neighbor": [
        {
            "address": R2,
            "remote-as": "internal",
            "timers": {"keepalive": 1, "holdtime": 3, "connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "ipv4-vpn": {
                    "admin-state": "enable",
                    "accept-own": True,
                    "keep-pre-policy-routes": True,
                },
            },
        }
    ],
    "address-family": {
        "ipv4-vpn": {
            "network": {
                "rd-as2": [
                    {
                        "administrator": 65001,
                        "assigned-number": 9,
                        "prefix": STATIC_NET,
                        "label": 999,
                    }
                ]
            }
        }
    },
}


def as2(number):
    return {"as2": {"administrator": 65001, "assigned-number": number}}


def rts(number):
    return {"as2": [{"global-admin": 65001, "local-admin": number}]}


def services(red_rd=1):
    "RED exporting with the RD 65001:red_rd, BLUE importing 65001:201."
    red = {
        "router-id": R1,
        "address-family": {
            "ipv4-unicast": {
                "redistribute": [{"protocol": "connected"}],
                "vpn-leaking": {
                    "export-to-vpn": True,
                    "export-route-distinguisher": as2(red_rd),
                    "export-route-target": rts(101),
                    "export-label": "auto",
                },
            }
        },
    }
    blue = {
        "router-id": R1,
        "address-family": {
            "ipv4-unicast": {
                "vpn-leaking": {
                    "import-from-vpn": True,
                    "export-route-distinguisher": as2(2),
                    "import-route-target": rts(201),
                }
            }
        },
    }
    return {
        "frr-services:services": {
            "l3vpn": [
                {"name": "RED", "vrf": "red", "frr-bgp:bgp": red},
                {"name": "BLUE", "vrf": "blue", "frr-bgp:bgp": blue},
            ]
        }
    }


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model, r2 with a classic bgpd, from accept_own/; r1's VRFs after the start."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        conf = os.path.join(CWD, TOPOLOGY, name, "frr.conf")
        if name == "r1":
            router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
        else:
            router.load_frr_config(conf, extra_daemons=["bgpd"])
    tgen.start_router()
    r1 = tgen.gears["r1"]
    for cmd in (
        "ip link add red type vrf table 10",
        "ip link set red up",
        "ip link add red0 type dummy",
        "ip link set red0 master red",
        "ip link set red0 up",
        "ip address add 10.10.1.1/24 dev red0",
        "ip link add blue type vrf table 20",
        "ip link set blue up",
    ):
        r1.cmd_raises(cmd)
    yield tgen
    tgen.stop_topology()


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"]


def source_is(r1, vrf):
    """A check: BLUE has 10.99.0.0/24 with the source vrf (the name of an
    instance's VRF, "default" for the base instance): every path of bgpd
    has it as its next hop VRF (route_vty_out(): "nhVrfName") and one is
    valid; zebra's route is installed, is BGP's and its active next hops
    are in vrf (lib/nexthop.c: "vrf", "active"). An invalid path or a
    route zebra did not install from BGP with the right VRF names does not
    pass."""

    def check():
        out = r1.vtysh_json("show bgp vrf blue ipv4 unicast json")
        if out is None or "routes" not in out:
            return "no table in bgpd's answer about BLUE"
        paths = out["routes"].get(STATIC_NET, [])
        if not paths:
            return "BLUE lacks %s" % STATIC_NET
        got = sorted(set(path.get("nhVrfName") for path in paths))
        if got != [vrf]:
            return "BLUE's paths of %s have the next hop VRFs %s, not %s" % (
                STATIC_NET,
                got,
                vrf,
            )
        if not any(path.get("valid") for path in paths):
            return "BLUE has no valid path of %s" % STATIC_NET
        out = r1.vtysh_json("show ip route vrf blue %s json" % STATIC_NET)
        if out is None:
            return "no JSON answer of zebra about blue"
        installed = [
            route for route in out.get(STATIC_NET, []) if route.get("installed")
        ]
        if not installed:
            return "zebra has not installed %s in blue" % STATIC_NET
        protocols = sorted(route.get("protocol") for route in installed)
        if protocols != ["bgp"]:
            return "zebra's blue has %s installed from %s, not bgp" % (
                STATIC_NET,
                protocols,
            )
        nexthops = [
            nexthop.get("vrf")
            for route in installed
            for nexthop in route.get("nexthops", [])
            if nexthop.get("active")
        ]
        if sorted(set(nexthops)) != [vrf]:
            return "zebra's blue has %s via the active VRFs %s, not %s" % (
                STATIC_NET,
                nexthops,
                vrf,
            )
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_start(tgen):
    "The static route back accept-own, in BLUE with the base instance as its source."
    r1, r2 = routers(tgen)
    edit_ok(r1, "merge", BGP, {MODULE: INSTANCE})
    edit_ok(r1, "replace", SERVICES, keeping_default(r1, services()))
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(source_is(r1, "default"), "the static route at the start", count=90)


def red_has_the_prefix(r1, present):
    """RED's red0 has an address in 10.99.0.0/24 (present) or none: RED
    exports the static route's prefix, under its own RD (the collision of
    the same RD and prefix as the static route)."""
    verb = "add" if present else "del"
    r1.cmd_raises("ip address %s %s dev red0" % (verb, RED_IN_STATIC))


def path_kind(path):
    """Which of the colliding paths path of r1's VPN table is: "r2" (sent
    back by r2), "red" (r1's own with RED's export route target) or
    "static" (r1's own without it)."""
    if path.get("peer", {}).get("peerId") == R2:
        return "r2"
    communities = path.get("extendedCommunity", {}).get("string", "").split()
    return "red" if "RT:65001:101" in communities else "static"


def collides(r1):
    """A check: RED has the static route's prefix in its table, and r1's
    VPN table holds three paths of it under the static RD, each once: the
    static route (r1's own, without RED's route target), RED's export
    (r1's own, with RT:65001:101) and the path r2 sent back."""

    def check():
        out = r1.vtysh_json("show bgp vrf red ipv4 unicast json")
        if out is None or "routes" not in out:
            return "no table in bgpd's answer about RED"
        if STATIC_NET not in out["routes"]:
            return "RED lacks %s" % STATIC_NET
        out = r1.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (STATIC_RD, STATIC_NET))
        if out is None:
            return "no JSON answer of bgpd about its VPN table"
        paths = out.get(STATIC_RD, {}).get("paths", [])
        got = sorted(path_kind(path) for path in paths)
        if got != ["r2", "red", "static"]:
            return "r1's VPN table has the paths %s of %s under %s" % (
                got,
                STATIC_NET,
                STATIC_RD,
            )
        return None

    return check


def test_an_instance_takes_the_rd(tgen):
    """RED exports the static route's prefix and takes the RD the route
    carries: the static route and RED's export share RD and prefix in r1's
    VPN table, r2 sends the one back accept-own. RED is its source, as at a
    start with that tree. The fault kept the base instance."""
    r1, _ = routers(tgen)
    # the RD first: under 65001:1 RED's export of the prefix would be a second path
    edit_ok(r1, "replace", SERVICES, keeping_default(r1, services(red_rd=9)))
    red_has_the_prefix(r1, True)
    wait_for(collides(r1), "RED's export of the static route's RD and prefix")
    wait_for(source_is(r1, "red"), "RED took the route's RD")


def test_an_instance_gives_up_the_rd(tgen):
    """RED back to 65001:1 without the prefix (with it RED would export it
    under 65001:1 as well, a second path in BLUE): the base instance is the
    source again."""
    r1, _ = routers(tgen)
    red_has_the_prefix(r1, False)
    edit_ok(r1, "replace", SERVICES, keeping_default(r1, services()))
    wait_for(source_is(r1, "default"), "RED gave up the route's RD")


def test_cold_start(tgen):
    """write memory with RED at 65001:9 exporting the static route's
    prefix, a restart of r1's daemons: RED is the source."""
    r1, r2 = routers(tgen)
    edit_ok(r1, "replace", SERVICES, keeping_default(r1, services(red_rd=9)))
    red_has_the_prefix(r1, True)
    wait_for(collides(r1), "RED's export of the static route's RD and prefix again")
    wait_for(source_is(r1, "red"), "RED took the route's RD again")
    peers = ((r2, R1),)
    before = sessions_before(peers)
    try:
        assert "[OK]" in r1.vtysh_cmd("write memory")
        r1.stop()
        r1.net.skip_remove_ips = True
        r1.start()
        config_loads_ok(r1)
        wait_for(backend(r1), "bgpd did not come back")
        wait_sessions_back(peers, before)
        wait_for(collides(r1), "the collision after a cold start", count=90)
        wait_for(source_is(r1, "red"), "the source after a cold start", count=90)
    finally:
        with open(os.path.join(CWD, TOPOLOGY, "r1", "frr.conf")) as conf:
            write_file(r1, "/etc/frr/frr.conf", conf.read())


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
