#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The import between instances of a bgpd --model (vpn-leaking/
import-from-instance) where the source writes no export route target: its
routes carry the route target of its RD, of the RD's type and value, made
from the RD's bytes whatever notation the instance shows its AS numbers
in (an RD as2 0:7 has no text in asdot+ that parses back). And the import
between instances in IPv6 unicast.

Topology leak/ (as test_bgp_model_vpn_import.py): r1 runs bgpd --model,
base instance AS 65001 with r2 (classic PE, AS 65002) as its VPN neighbor.
The tenants RED (VRF red, r1-eth1, CE r3 with NET3) and BLUE (VRF blue,
r1-eth2, CE r4 with NET4) have no AS of their own; BLUE shows its AS
numbers in asdot+. RED has an IPv6 session to r3 as well, BLUE a
connected IPv6 network NET6.

Each promise is read where it shows: RED's tables, zebra's red, the CE r3,
r1's VPN table (RD, route target), r2's VPN table (none of the routes
leaves r1), bgpd's state text (`import vrf blue`).

- RED imports BLUE, BLUE writes the RD as2 0:7 and no route target: r1's
  VPN table has NET4 under 0:7 with the route target 0:7, RED, zebra's red
  and r3 have NET4, r2 none.
- RED imports BLUE in IPv6 unicast (BLUE's RD as2 65001:6): RED, zebra's
  red and r3 have NET6.
- bgpd started again and a cold start: as the live edits left it.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.bgp_restart_peers import sessions_before, wait_sessions_back
from lib.mgmt_edit import config_loads_ok, edit_ok, vtysh_lines, vtysh_ok
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    SERVICES,
    backend,
    blocks,
    established,
    wait_for,
    write_file,
)
from tenant_neighbor_lib import has_route, in_rib

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "leak"
MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R2 = "10.0.12.2"
R3 = "10.0.3.3"
R4 = "10.0.4.4"
R1_RED6 = "2001:db8:3::1"
R3_6 = "2001:db8:3::3"
NET4 = "203.0.113.4/32"
NET6 = "2001:db8:4::/64"
# BLUE's RD in IPv4 unicast, as the base instance's VPN table shows it, and its route target
ZERO_RD = "0:7"
ZERO_RT = "RT:0:7"

INSTANCE = {
    "autonomous-system": 65001,
    "router-id": R1,
    "ebgp-requires-policy": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": R2,
            "remote-as": 65002,
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "ipv4-vpn": {"admin-state": "enable"},
                "ipv6-vpn": {"admin-state": "enable"},
            },
        }
    ],
}


def red():
    "RED: its CE r3 in IPv4 and IPv6, importing BLUE in both families."
    return {
        "router-id": "10.0.3.1",
        "ebgp-requires-policy": False,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": [
            {"address": R3, "remote-as": 65003},
            {
                "address": R3_6,
                "remote-as": 65003,
                "address-family": {
                    "ipv4-unicast": {"admin-state": "disable"},
                    "ipv6-unicast": {"admin-state": "enable"},
                },
            },
        ],
        "address-family": {
            "ipv4-unicast": {
                "vpn-leaking": {"import-from-instance": [{"instance": "BLUE"}]}
            },
            "ipv6-unicast": {
                "vpn-leaking": {"import-from-instance": [{"instance": "BLUE"}]}
            },
        },
    }


def blue():
    """BLUE: its CE r4, AS numbers in asdot+, a source with the RD as2 0:7
    in IPv4 and as2 65001:6 in IPv6 (its connected networks), no export
    route target in either."""
    return {
        "router-id": "10.0.4.1",
        "as-notation": "dot-plus",
        "ebgp-requires-policy": False,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": [{"address": R4, "remote-as": 65004}],
        "address-family": {
            "ipv4-unicast": {
                "vpn-leaking": {
                    "export-route-distinguisher": {
                        "as2": {"administrator": 0, "assigned-number": 7}
                    }
                }
            },
            "ipv6-unicast": {
                "redistribute": [{"protocol": "connected"}],
                "vpn-leaking": {
                    "export-route-distinguisher": {
                        "as2": {"administrator": 65001, "assigned-number": 6}
                    }
                },
            },
        },
    }


def services():
    return {
        "frr-services:services": {
            "l3vpn": [
                {"name": "RED", "vrf": "red", "frr-bgp:bgp": red()},
                {"name": "BLUE", "vrf": "blue", "frr-bgp:bgp": blue()},
            ]
        }
    }


@pytest.fixture(scope="module")
def tgen(request):
    """r1 with bgpd --model, r2, r3 and r4 with a classic bgpd, from leak/.
    The VRFs of r1 and the IPv6 addresses are made after the start (a start
    flushes the addresses the test gives); r3 gets its IPv6 session to RED
    by commands."""
    tgen = Topogen(
        {"s1": ("r1", "r2"), "s2": ("r1", "r3"), "s3": ("r1", "r4")},
        request.module.__name__,
    )
    tgen.start_topology()
    for name, router in tgen.routers().items():
        conf = os.path.join(CWD, TOPOLOGY, name, "frr.conf")
        if name == "r1":
            router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
        else:
            router.load_frr_config(conf, extra_daemons=["bgpd"])
    tgen.start_router()
    r1 = tgen.gears["r1"]
    for vrf, table, device, address, address6 in (
        ("red", 10, "r1-eth1", "10.0.3.1/24", R1_RED6 + "/64"),
        ("blue", 20, "r1-eth2", "10.0.4.1/24", "2001:db8:4::1/64"),
    ):
        r1.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
        r1.cmd_raises("ip link set %s up" % vrf)
        r1.cmd_raises("ip link set %s master %s" % (device, vrf))
        r1.cmd_raises("ip link set %s up" % device)
        r1.cmd_raises("ip addr replace %s dev %s" % (address, device))
        r1.cmd_raises("ip -6 addr replace %s dev %s nodad" % (address6, device))
    r3 = tgen.gears["r3"]
    r3.cmd_raises("ip -6 addr replace %s/64 dev r3-eth0 nodad" % R3_6)
    status, out = vtysh_lines(
        r3,
        [
            "configure terminal",
            "router bgp 65003",
            "neighbor %s remote-as 65001" % R1_RED6,
            "neighbor %s timers 3 10" % R1_RED6,
            "neighbor %s timers connect 1" % R1_RED6,
            "address-family ipv6 unicast",
            "neighbor %s activate" % R1_RED6,
        ],
    )
    vtysh_ok(r3, "r3's IPv6 session to RED", status, out)
    yield tgen
    tgen.stop_topology()


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tuple(tgen.gears[name] for name in ("r1", "r2", "r3", "r4"))


def vtysh_json(router, cmd):
    "router's JSON answer to cmd, None where the answer is none (a daemon's error)."
    try:
        return json.loads(router.vtysh_cmd(cmd) or "{}")
    except ValueError:
        return None


def vpn_route(router, rd_text, prefix, rt=None, present=True):
    """A check: router's IPv4 VPN table has prefix under rd_text, each path
    with the route target text rt where given; or has none. An answer that
    is no JSON fails both."""

    def check():
        out = vtysh_json(router, "show bgp ipv4 vpn rd %s %s json" % (rd_text, prefix))
        if out is None:
            return "%s: no JSON answer about %s %s" % (router.name, rd_text, prefix)
        paths = out.get(rd_text, {}).get("paths", [])
        if not present:
            return (
                None if not paths else "%s has %s %s" % (router.name, rd_text, prefix)
            )
        if not paths:
            return "%s lacks %s %s" % (router.name, rd_text, prefix)
        for path in paths:
            got = path.get("extendedCommunity", {}).get("string", "")
            if rt is not None and got != rt:
                return "%s: %s %s carries %r, not %r" % (
                    router.name,
                    rd_text,
                    prefix,
                    got,
                    rt,
                )
        return None

    return check


def has_route6(router, prefix, present=True, vrf=None):
    "A check: router's IPv6 unicast BGP table (of the VRF vrf) has prefix or not."

    def check():
        command = "show bgp ipv6 unicast json"
        if vrf:
            command = "show bgp vrf %s ipv6 unicast json" % vrf
        out = vtysh_json(router, command)
        if out is None:
            return "%s: no JSON answer of bgpd" % router.name
        if (prefix in out.get("routes", {})) == present:
            return None
        return "%s%s: %s %s" % (
            router.name,
            " vrf %s" % vrf if vrf else "",
            prefix,
            "missing" if present else "present",
        )

    return check


def in_rib6(router, prefix, vrf):
    "A check: router's zebra has an installed IPv6 route to prefix in the VRF vrf."

    def check():
        out = vtysh_json(router, "show ipv6 route vrf %s %s json" % (vrf, prefix))
        if out is None:
            return "%s: no JSON answer of zebra" % router.name
        if any(route.get("installed") for route in out.get(prefix, [])):
            return None
        return "%s: zebra's VRF %s has no installed route to %s" % (
            router.name,
            vrf,
            prefix,
        )

    return check


def state_has(router, vrf, line):
    "A check: bgpd's state text of the instance of vrf has line."

    def check():
        if line in blocks(router).get("vrf %s" % vrf, []):
            return None
        return "%s: bgpd's state of vrf %s lacks %r" % (router.name, vrf, line)

    return check


def all_of(*checks):
    "A check that passes where every one of checks passes."

    def check():
        for one in checks:
            result = one()
            if result:
                return result
        return None

    return check


def imports_hold(r1, r2, r3):
    "A check: RED's imports of BLUE in both families, as the module describes them."
    return all_of(
        state_has(r1, "red", "import vrf blue"),
        vpn_route(r1, ZERO_RD, NET4, rt=ZERO_RT),
        has_route(r1, NET4, vrf="red"),
        in_rib(r1, NET4, "red"),
        has_route(r3, NET4),
        vpn_route(r2, ZERO_RD, NET4, present=False),
        has_route6(r1, NET6, vrf="red"),
        in_rib6(r1, NET6, "red"),
        has_route6(r3, NET6),
    )


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_instances_come_up(tgen):
    r1, r2, r3, r4 = routers(tgen)
    edit_ok(r1, "replace", BGP, {MODULE: INSTANCE})
    edit_ok(r1, "replace", SERVICES, services())
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(established(r3, "10.0.3.1"), "r3 never reached RED", count=90)
    wait_for(established(r3, R1_RED6), "r3 never reached RED in IPv6", count=90)
    wait_for(established(r4, "10.0.4.1"), "r4 never reached BLUE", count=90)
    wait_for(has_route(r1, NET4, vrf="blue"), "BLUE lacks r4's route")


def test_route_target_of_an_as_zero_rd_in_asdot_plus(tgen):
    """BLUE's RD as2 0:7, no route target, AS numbers in asdot+: its route
    in r1's VPN table carries the route target 0:7, RED, zebra's red and
    r3 have NET4, r2 none."""
    r1, r2, r3, _ = routers(tgen)
    wait_for(state_has(r1, "red", "import vrf blue"), "the import in bgpd")
    wait_for(vpn_route(r1, ZERO_RD, NET4, rt=ZERO_RT), "BLUE's route in r1's VPN table")
    wait_for(has_route(r1, NET4, vrf="red"), "RED lacks NET4")
    wait_for(in_rib(r1, NET4, "red"), "zebra's red lacks NET4")
    wait_for(has_route(r3, NET4), "r3 lacks NET4")
    assert vpn_route(r2, ZERO_RD, NET4, present=False)() is None, "NET4 reached r2"


def test_import_between_instances_in_ipv6(tgen):
    "RED imports BLUE in IPv6 unicast: RED, zebra's red and r3 have NET6."
    r1, _, r3, _ = routers(tgen)
    wait_for(has_route6(r1, NET6, vrf="blue"), "BLUE lacks its own NET6")
    wait_for(has_route6(r1, NET6, vrf="red"), "RED lacks NET6")
    wait_for(in_rib6(r1, NET6, "red"), "zebra's red lacks NET6")
    wait_for(has_route6(r3, NET6), "r3 lacks NET6")


def peers_of(r2, r3, r4):
    return ((r2, R1), (r3, "10.0.3.1"), (r3, R1_RED6), (r4, "10.0.4.1"))


def test_bgpd_restarts(tgen):
    "bgpd stopped and started again: it takes the imports from mgmtd's running."
    r1, r2, r3, r4 = routers(tgen)
    peers = peers_of(r2, r3, r4)
    before = sessions_before(peers)
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_sessions_back(peers, before)
    wait_for(imports_hold(r1, r2, r3), "the imports after bgpd's start", 90)


def test_cold_start(tgen):
    "write memory and a restart of r1's daemons: the imports as the live edits left them."
    r1, r2, r3, r4 = routers(tgen)
    peers = peers_of(r2, r3, r4)
    wait_for(imports_hold(r1, r2, r3), "the imports before the cold start")
    before = sessions_before(peers)
    try:
        assert "[OK]" in r1.vtysh_cmd("write memory")
        r1.stop()
        # the VRFs and their addresses are the topology's, not configuration
        r1.net.skip_remove_ips = True
        r1.start()
        config_loads_ok(r1)
        wait_for(backend(r1), "bgpd did not come back")
        wait_sessions_back(peers, before)
        wait_for(imports_hold(r1, r2, r3), "the imports after a cold start", 90)
    finally:
        with open(os.path.join(CWD, TOPOLOGY, "r1", "frr.conf")) as conf:
            write_file(r1, "/etc/frr/frr.conf", conf.read())


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
