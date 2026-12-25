#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The VPN copies of a tenant carry the router ID of the base instance as
their originator ID: a new router ID of the base reaches the copies of
every tenant that exports, not only the base's own.

Topology ibgp_pe/: r1 runs bgpd --model, base AS 65001 with r2 (PE, AS
65001, iBGP) as its VPN neighbor on r1-eth0. The tenant RED (VRF red,
table 10) exports its network 10.15.1.0/24 under 65001:1 with the route
target 65001:101 and the label 101.

- With the base's router ID 10.0.12.1, the copy of RED's network in r1's
  VPN table has the originator ID 10.0.12.1.
- The base's router ID becomes 10.0.12.11 in the tree: the copy has the
  originator ID 10.0.12.11.

After every step the record of copies of r1 and r2 has no error
(lib/bgp_copies.py).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import bgp_copies
from lib.mgmt_edit import config_loads_ok, edits_ok, type_edits
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    backend,
    established,
    keeping_default,
    wait_for,
    ORIGINS,
    origin_vrfs,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "ibgp_pe"
MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R1_NEW = "10.0.12.11"
R2 = "10.0.12.2"
RED_RD = "65001:1"
NETWORK = "10.15.1.0/24"
RED_TABLE = 10


def instance(router_id):
    "The base instance of r1 with router_id."
    return {
        "autonomous-system": 65001,
        "router-id": router_id,
        "ebgp-requires-policy": False,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": [
            {
                "address": R2,
                "remote-as": 65001,
                "address-family": {
                    "ipv4-unicast": {"admin-state": "disable"},
                    "ipv4-vpn": {"admin-state": "enable"},
                },
            }
        ],
    }


EXPORT = {
    "export-to-vpn": True,
    "export-route-distinguisher": {
        "as2": {"administrator": 65001, "assigned-number": 1}
    },
    "export-route-target": {"as2": [{"global-admin": 65001, "local-admin": 101}]},
    "export-label": 101,
}

RED = {
    "frr-vrf:vrf": [
        {
            "name": "RED",
            "linux-vrf": "red",
            MODULE: {
                "router-id": "10.0.3.1",
                "network-requires-rib-route": False,
                "address-family": {
                    "ipv4-unicast": {
                        "vpn-leaking": EXPORT,
                        "network": [{"prefix": NETWORK}],
                    }
                },
            },
        }
    ]
}


@pytest.fixture(scope="module")
def tgen(request):
    "As test_bgp_model_vpn_export_labels.py, from ibgp_pe/."
    tgen = Topogen(
        {"s1": ("r1", "r2"), "s2": ("r1", "r3"), "s3": ("r1", "r4")},
        request.module.__name__,
    )
    tgen.start_topology()
    origin_vrfs(tgen.gears["r2"], *ORIGINS)
    for name, router in tgen.routers().items():
        conf = os.path.join(CWD, TOPOLOGY, name, "frr.conf")
        router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add red type vrf table %d" % RED_TABLE)
    r1.cmd_raises("ip link set red up")
    yield tgen
    tgen.stop_topology()


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"]


def originator(router, router_id):
    "A check: router holds one copy of RED's network, of originator ID router_id."

    def check():
        out = router.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (RED_RD, NETWORK))
        if out is None:
            return "%s did not answer" % router.name
        paths = out.get(RED_RD, {}).get("paths", [])
        got = [path.get("originatorId") for path in paths]
        if got != [router_id]:
            return "%s: the copies of %s %s have the originator IDs %s, not [%s]" % (
                router.name,
                RED_RD,
                NETWORK,
                got,
                router_id,
            )
        return None

    return check


def test_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_copy_of_the_base_router_id(tgen):
    "RED's copy carries the base's router ID as its originator ID."
    r1, r2 = routers(tgen)
    edits_ok(
        r1,
        [("replace", BGP, {MODULE: instance(R1)})]
        + type_edits("default", {MODULE: instance(R1)}),
    )
    edits_ok(r1, keeping_default(r1, RED))
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(originator(r1, R1), "RED's copy in r1's VPN table")
    bgp_copies.check("the copy of the base's router ID")


def test_copy_follows_a_new_base_router_id(tgen):
    "The base's router ID changes in the tree: RED's copy carries the new one."
    r1, _ = routers(tgen)
    edits_ok(r1, [("replace", BGP, {MODULE: instance(R1_NEW)})])
    wait_for(originator(r1, R1_NEW), "RED's copy after the base's new router ID")
    bgp_copies.check("the copy of the base's new router ID")


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
