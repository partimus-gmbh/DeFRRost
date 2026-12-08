#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Accept-own with a route of
r1's own RD coming back, in a
bgpd --model: the classic case of
bgp_vpn_leaking/test_bgp_vpn_accept_own_replay.py with the leaking from the
tree.

Topology accept_own/: r1 runs bgpd --model, base instance AS 65001; r2
(classic) is its route reflector (iBGP) in IPv4 VPN and sends r1's own VPN
routes back with ACCEPT_OWN and the route targets 65001:101 and 65001:201.
r1's neighbor r2 has accept-own and keeps the routes it received
(keep-pre-policy-routes). The tenant RED (VRF red, red0 10.10.1.0/24,
redistribute connected) exports with RD 65001:1, route target 65001:101,
label auto; BLUE (VRF blue) imports 65001:201 with RD 65001:2. RED's own
export carries 65001:101 only, so BLUE has RED's route through the
reflected path alone.

Each state is read at r1's VPN table (the path of r2), BLUE's table and
zebra's blue. A fresh session to r2 is the cold start of the same tree.

- RED exports 65001:102 instead: no instance exports the route target the
  reflected path carries, the replay rejects it: the path and its import
  go, as after a fresh session. Back to 65001:101: both return. The same
  with retain-all-vpn-routes false.
- BLUE taking RED's RD is refused: one RD
  names one instance.
- A cold start of r1 (write memory, restart): admitted again.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.bgp_restart_peers import sessions_before, wait_sessions_back
from lib.mgmt_edit import config_loads_ok, edit_ok, edit_refused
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
RED_RD = "65001:1"
RED_NET = "10.10.1.0/24"

SHARED_RD = (
    "an RD names the routes of one instance (RFC 4364 section 4.2), so two "
    "instances cannot export with it"
)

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
}


def as2(number):
    return {"as2": {"administrator": 65001, "assigned-number": number}}


def rts(number):
    return {"as2": [{"global-admin": 65001, "local-admin": number}]}


def services(red_rt=101, blue_rd=2):
    "RED exporting with the route target 65001:red_rt, BLUE importing with RD 65001:blue_rd."
    red = {
        "router-id": R1,
        "address-family": {
            "ipv4-unicast": {
                "redistribute": [{"protocol": "connected"}],
                "vpn-leaking": {
                    "export-to-vpn": True,
                    "export-route-distinguisher": as2(1),
                    "export-route-target": rts(red_rt),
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
                    "export-route-distinguisher": as2(blue_rd),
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


def asserting(check, what):
    """check (None when it holds) as a callback of edit_refused(), which
    asserts by itself."""

    def run():
        result = check()
        assert result is None, "%s: %s" % (what, result)

    return run


def reflected_paths(r1):
    """The paths of RED's route under RED's RD in r1's VPN table that r2
    sent, None where bgpd did not answer."""
    out = r1.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (RED_RD, RED_NET))
    if out is None:
        return None
    return [
        path
        for path in out.get(RED_RD, {}).get("paths", [])
        if path.get("peer", {}).get("peerId") == R2
    ]


def blue_has_bgp(r1):
    "Whether BLUE's table has RED_NET, None where bgpd printed no table of BLUE."
    out = r1.vtysh_json("show bgp vrf blue ipv4 unicast json")
    if out is None or "routes" not in out:
        return None
    return RED_NET in out["routes"]


def blue_has_zebra(r1):
    "Whether zebra's blue has RED_NET, None where zebra did not answer."
    out = r1.vtysh_json("show ip route vrf blue %s json" % RED_NET)
    if out is None:
        return None
    return RED_NET in out


def admitted(r1):
    "A check: r2's path in r1's VPN table, its import in BLUE and zebra's blue."

    def check():
        paths = reflected_paths(r1)
        if paths is None or len(paths) != 1:
            return "r1 holds %s paths of r2" % (len(paths) if paths else paths)
        if not blue_has_bgp(r1):
            return "BLUE lacks %s" % RED_NET
        if not blue_has_zebra(r1):
            return "zebra's blue lacks %s" % RED_NET
        return None

    return check


def rejected(r1):
    "A check: no path of r2 in r1's VPN table, nothing of it in BLUE or zebra."

    def check():
        paths, bgp, zebra = reflected_paths(r1), blue_has_bgp(r1), blue_has_zebra(r1)
        if None in (paths, bgp, zebra):
            return "no answer: r1's paths %s, BLUE %s, zebra %s" % (paths, bgp, zebra)
        if paths:
            return "r1 still holds r2's path"
        if bgp:
            return "BLUE still has %s" % RED_NET
        if zebra:
            return "zebra's blue still has %s" % RED_NET
        return None

    return check


def received(r1):
    "r2's route is in what r1 keeps of r2 (keep-pre-policy-routes)."
    out = r1.vtysh_cmd("show bgp ipv4 vpn neighbors %s received-routes json" % R2)
    return None if RED_NET in out else "r2 has not sent %s again" % RED_NET


def fresh_session(r1):
    "The cold start of the session: a new one to r2, its routes received anew."
    r1.vtysh_cmd("clear bgp %s" % R2)
    wait_for(established(r1, R2), "r1's session to r2 again")
    wait_for(lambda: received(r1), "r2's route received again")


def retain(r1, value):
    "retain-all-vpn-routes of IPv4 VPN: False, or None for unset."
    if value is None:
        edit_ok(r1, "delete", BGP + "/address-family/ipv4-vpn/retain-all-vpn-routes")
    else:
        edit_ok(
            r1,
            "merge",
            BGP,
            {
                MODULE: {
                    "address-family": {"ipv4-vpn": {"retain-all-vpn-routes": value}}
                }
            },
        )


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_start(tgen):
    "r2's path admitted, BLUE has RED's route through it."
    r1, r2 = routers(tgen)
    edit_ok(r1, "merge", BGP, {MODULE: INSTANCE})
    edit_ok(r1, "replace", SERVICES, keeping_default(r1, services()))
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(admitted(r1), "the reflected route at the start", count=90)


def eligibility_round(r1, what):
    "RED exports 65001:102, then 65001:101 again."
    edit_ok(r1, "replace", SERVICES, keeping_default(r1, services(red_rt=102)))
    wait_for(rejected(r1), "%s: no instance exports 65001:101" % what)
    fresh_session(r1)
    wait_for(rejected(r1), "%s: a fresh session, none exports 65001:101" % what)
    edit_ok(r1, "replace", SERVICES, keeping_default(r1, services()))
    wait_for(admitted(r1), "%s: RED exports 65001:101 again" % what)


def test_loss_of_eligibility(tgen):
    """The replay of the stored route finds the path accept-own
    stored, and the admission that rejects it now removes it with its
    import, as a fresh session does."""
    r1, _ = routers(tgen)
    eligibility_round(r1, "retain-all")


def test_loss_of_eligibility_no_retain(tgen):
    "Without retain-all (BLUE's import keeps the interest)."
    r1, _ = routers(tgen)
    retain(r1, False)
    wait_for(admitted(r1), "no retain-all")
    eligibility_round(r1, "no retain-all")
    retain(r1, None)
    wait_for(admitted(r1), "retain-all unset")


def test_rd_of_the_importer_refused(tgen):
    """BLUE with the RD RED exports with is refused, the
    admitted route stays."""
    r1, _ = routers(tgen)
    edit_refused(
        r1,
        "replace",
        SERVICES,
        keeping_default(r1, services(blue_rd=1)),
        SHARED_RD,
        SERVICES,
        unchanged=asserting(admitted(r1), "the refused RD changed the import"),
    )


def test_cold_start(tgen):
    "write memory and a restart of r1's daemons: admitted again."
    r1, r2 = routers(tgen)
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
        wait_for(admitted(r1), "the reflected route after a cold start", count=90)
    finally:
        with open(os.path.join(CWD, TOPOLOGY, "r1", "frr.conf")) as conf:
            write_file(r1, "/etc/frr/frr.conf", conf.read())


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
