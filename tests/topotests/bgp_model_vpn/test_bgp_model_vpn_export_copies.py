#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The VPN export copies of a route follow the route: a route of a tenant
that is replaced by another of the same prefix leaves one VPN path, the
newer one's.

Topology ibgp_pe/: r1 runs bgpd --model, base AS 65001 with r2 (PE, AS
65001, iBGP) as its VPN neighbor on r1-eth0. The tenant RED (VRF red,
table 10, r1-eth1) exports under 65001:1 with the route target 65001:101
and the label 101.

- RED has the network 10.15.1.0/24 (origin IGP) and the aggregate
  10.15.0.0/16 over it: r1's VPN table holds one path of the aggregate
  under 65001:1, of origin IGP, and r2 has it with that origin.
- RED redistributes kernel and table 10 gains the kernel route
  10.15.2.0/24: a contributor of origin incomplete, so the aggregate is
  replaced by one of origin incomplete. r1's VPN table holds one path of
  the aggregate under 65001:1, of origin incomplete, and r2 has that
  origin.
- The kernel route goes: the aggregate is replaced by one of origin IGP
  again, one path, at r1 and at r2.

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
R2 = "10.0.12.2"
R3 = "10.0.3.3"
RED_RD = "65001:1"
NETWORK = "10.15.1.0/24"
KERNEL = "10.15.2.0/24"
AGGREGATE = "10.15.0.0/16"
RED_TABLE = 10

INSTANCE = {
    "autonomous-system": 65001,
    "router-id": R1,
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


def red(redistribute):
    "The tree of RED: its export, network and aggregate, kernel redistributed where asked."
    unicast = {
        "vpn-leaking": EXPORT,
        "network": [{"prefix": NETWORK}],
        "aggregate": [{"prefix": AGGREGATE}],
    }
    if redistribute:
        unicast["redistribute"] = [{"protocol": "kernel"}]
    bgp = {
        "router-id": "10.0.3.1",
        "ebgp-requires-policy": False,
        "network-requires-rib-route": False,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": [{"address": R3, "remote-as": 65003}],
        "address-family": {"ipv4-unicast": unicast},
    }
    return {"frr-vrf:vrf": [{"name": "RED", "linux-vrf": "red", MODULE: bgp}]}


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
    r1.cmd_raises("ip link set r1-eth1 master red")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.cmd_raises("ip addr replace 10.0.3.1/24 dev r1-eth1")
    yield tgen
    tgen.stop_topology()


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"]


def aggregate_paths(router):
    "The paths of the aggregate under RED's RD in router's VPN table ([] none, None no answer)."
    out = router.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (RED_RD, AGGREGATE))
    if out is None:
        return None
    return out.get(RED_RD, {}).get("paths", [])


def one_aggregate(router, origin):
    "A check: router holds one path of the aggregate under RED's RD, of origin."

    def check():
        paths = aggregate_paths(router)
        if paths is None:
            return "%s did not answer" % router.name
        origins = [path.get("origin") for path in paths]
        if origins != [origin]:
            return "%s: the paths of %s %s have the origins %s, not [%s]" % (
                router.name,
                RED_RD,
                AGGREGATE,
                origins,
                origin,
            )
        return None

    return check


def kernel_route(r1, add):
    r1.cmd_raises(
        "ip route %s blackhole %s table %d"
        % ("replace" if add else "del", KERNEL, RED_TABLE)
    )


def test_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_aggregate_of_a_network(tgen):
    "RED's aggregate over its network: one VPN path of origin IGP, at r1 and r2."
    r1, r2 = routers(tgen)
    edits_ok(
        r1,
        [("replace", BGP, {MODULE: INSTANCE})]
        + type_edits("default", {MODULE: INSTANCE}),
    )
    edits_ok(r1, keeping_default(r1, red(redistribute=True)))
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(one_aggregate(r1, "IGP"), "the aggregate in r1's VPN table")
    wait_for(one_aggregate(r2, "IGP"), "the aggregate at r2")
    bgp_copies.check("the aggregate of a network")


def test_aggregate_replaced_by_a_contributor(tgen):
    """A redistributed contributor of origin incomplete replaces the
    aggregate by one of origin incomplete: one VPN path, the new one."""
    r1, r2 = routers(tgen)
    kernel_route(r1, True)
    wait_for(
        one_aggregate(r1, "incomplete"), "the replaced aggregate in r1's VPN table"
    )
    wait_for(one_aggregate(r2, "incomplete"), "the replaced aggregate at r2")
    bgp_copies.check("the aggregate replaced by a contributor")


def test_aggregate_replaced_again(tgen):
    "The contributor goes: the aggregate of origin IGP again, one VPN path."
    r1, r2 = routers(tgen)
    kernel_route(r1, False)
    wait_for(one_aggregate(r1, "IGP"), "the aggregate back in r1's VPN table")
    wait_for(one_aggregate(r2, "IGP"), "the aggregate back at r2")
    bgp_copies.check("the aggregate replaced again")


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
