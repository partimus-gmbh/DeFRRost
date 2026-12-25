#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The VPN export copies of a prefix follow the selection of the prefix where
the export route-map reads it: the map sets the link bandwidth computed from
the number of multipaths, which only the selected path gets.

Topology ibgp_pe/: r1 runs bgpd --model, base AS 65001 with r2 (PE, AS
65001, iBGP) as its VPN neighbor on r1-eth0. The tenant RED (VRF red,
table 10, r1-eth1) has r3 (AS 65003) as its eBGP neighbor and exports under
65001:1 with the route target 65001:101 and the label 101. Its network
10.15.8.0/24 shows that it exports. One path counts as 1 Mbit/s.

- r3 announces 10.15.7.0/24: the route is selected, its copy at r1 has the
  bandwidth of one path.
- RED gets the network 10.15.7.0/24, which is selected: its copy has the
  bandwidth, that of r3's route has none anymore.
- The network goes: the copy of r3's route has the bandwidth.
- The network is back: its copy has the bandwidth, the other has none.

After every step the record of copies of r1 and r2 has no error
(lib/bgp_copies.py).
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import bgp_copies
from lib.mgmt_edit import (
    config_loads_ok,
    edits_ok,
    native_edit_ok,
    type_edits,
    typed_on,
)
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    backend,
    established,
    keeping_default,
    tenant_path,
    wait_for,
    ORIGINS,
    origin_vrfs,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "ibgp_pe"
MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R1_RED = "10.0.3.1"
R2 = "10.0.12.2"
R3 = "10.0.3.3"
RED_RD = "65001:1"
RED_TABLE = 10
PREFIX = "10.15.7.0/24"
READY_NETWORK = "10.15.8.0/24"
# bytes per second of one path at the reference bandwidth
ONE_PATH = 125000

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
    "export-route-map": "COMPUTED",
}

RED = {
    "frr-vrf:vrf": [
        {
            "name": "RED",
            "linux-vrf": "red",
            MODULE: {
                "router-id": R1_RED,
                "ebgp-requires-policy": False,
                "network-requires-rib-route": False,
                "neighbor-defaults": {"timers": {"connect-retry": 1}},
                "neighbor": [{"address": R3, "remote-as": 65003}],
                "address-family": {
                    "ipv4-unicast": {
                        "vpn-leaking": EXPORT,
                        "network": [{"prefix": READY_NETWORK}],
                    }
                },
            },
        }
    ]
}

# the export route-map of RED: the bandwidth by the number of multipaths
COMPUTED_MAP = {
    "frr-route-map:lib": {
        "route-map": [
            {
                "name": "COMPUTED",
                "entry": [
                    {
                        "sequence": 10,
                        "action": "permit",
                        "set-action": [
                            {
                                "action": "frr-bgp-route-map:set-extcommunity-lb",
                                "rmap-set-action": {
                                    "frr-bgp-route-map:extcommunity-lb": {
                                        "lb-type": "computed-bandwidth"
                                    }
                                },
                            }
                        ],
                    }
                ],
            }
        ]
    }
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
    r1.cmd_raises("ip link set r1-eth1 master red")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.cmd_raises("ip addr replace %s/24 dev r1-eth1" % R1_RED)
    yield tgen
    tgen.stop_topology()


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]


def copies_with(r1, prefix, want):
    """A check: the copies of prefix in r1's VPN table under RED's RD have the
    link bandwidths want, by the AS path of the route ("" for RED's own)."""

    def bandwidth(path):
        text = path.get("extendedCommunity", {}).get("string", "")
        found = re.search(r"LB:\d+:(\d+)", text)
        return int(found.group(1)) if found else None

    def check():
        out = r1.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (RED_RD, prefix))
        if out is None:
            return "r1 gave no answer"
        got = {}
        for path in out.get(RED_RD, {}).get("paths", []):
            segments = path.get("aspath", {}).get("segments", [])
            source = " ".join(str(asn) for part in segments for asn in part["list"])
            got[source] = bandwidth(path)
        if got == want:
            return None
        return "r1's copies of %s have the bandwidths %s, not %s" % (prefix, got, want)

    return check


def exported(r1, prefix):
    "A check: r1's VPN table has a copy of prefix under RED's RD."

    def check():
        out = r1.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (RED_RD, prefix))
        if out and out.get(RED_RD, {}).get("paths"):
            return None
        return "r1 has no copy of %s" % prefix

    return check


def red_network(r1, present):
    "RED's network PREFIX, configured or deleted."
    family = tenant_path("RED") + "/address-family/ipv4-unicast"
    if not present:
        edits_ok(r1, [("remove", family + "/network[prefix='%s']" % PREFIX, None)])
        return
    tree = {"address-family": {"ipv4-unicast": {"network": [{"prefix": PREFIX}]}}}
    edits_ok(r1, [("merge", tenant_path("RED"), {MODULE: tree})])


def test_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_copy_of_the_only_route(tgen):
    "r3's route is the only one and selected: its copy has the bandwidth."
    r1, r2, r3 = routers(tgen)
    native_edit_ok(r1, "merge", "/", typed_on(r1, COMPUTED_MAP))
    edits_ok(
        r1,
        [("replace", BGP, {MODULE: INSTANCE})]
        + type_edits("default", {MODULE: INSTANCE}),
    )
    edits_ok(r1, keeping_default(r1, RED))
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(established(r3, R1_RED), "r3 never reached r1", count=90)
    wait_for(exported(r1, READY_NETWORK), "the export of RED")
    family = {"ipv4-unicast": {"network": [{"prefix": PREFIX}]}}
    edits_ok(r3, [("merge", BGP, {MODULE: {"address-family": family}})])
    wait_for(copies_with(r1, PREFIX, {"65003": ONE_PATH}), "r3's route selected")
    bgp_copies.check("r3's route selected")


def test_copies_after_another_route_is_selected(tgen):
    "RED's own network is selected: its copy has the bandwidth, the other none."
    r1, _, _ = routers(tgen)
    red_network(r1, True)
    wait_for(
        copies_with(r1, PREFIX, {"": ONE_PATH, "65003": None}), "the network selected"
    )
    bgp_copies.check("the network selected")


def test_copy_after_the_selected_route_is_gone(tgen):
    "RED's network goes: the copy of r3's route has the bandwidth."
    r1, _, _ = routers(tgen)
    red_network(r1, False)
    wait_for(copies_with(r1, PREFIX, {"65003": ONE_PATH}), "r3's route selected again")
    bgp_copies.check("the network gone")


def test_copies_after_the_network_is_back(tgen):
    "RED's network is back: its copy has the bandwidth, the other none."
    r1, _, _ = routers(tgen)
    red_network(r1, True)
    wait_for(copies_with(r1, PREFIX, {"": ONE_PATH, "65003": None}), "the network back")
    bgp_copies.check("the network back")


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
