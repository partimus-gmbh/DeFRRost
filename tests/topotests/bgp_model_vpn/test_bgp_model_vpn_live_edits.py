#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Three live edits of the VPN leaking from the tree, each with the result
of a cold start with the same tree. Topology leak/ (see
test_bgp_model_vpn_leaking.py): r1 runs bgpd --model, base AS 65001 with
r2 (classic PE, eBGP) as its VPN neighbor; the tenants RED and BLUE with
their CEs r3 and r4. r2 originates 10.2.2.0/24 (route target 65001:100)
and 10.2.4.0/24 (65001:200).

- export-next-hop of RED: set, changed together with the label in one
  commit, unset, set again: RED's route in r1's VPN table has the next hop
  of the tree and is marked "announce next hop self" exactly when the tree
  names none, as after a cold start.
- import-from-vpn of the base: r2's route 10.2.2.0/24 in the base's IPv4
  unicast table, then, with the vpn-leaking of the base removed, not, as a
  cold start without it.
- The replay of r2 without retain-all: a commit that stages an import
  route target in BLUE (no import-from-vpn), then a commit that switches
  BLUE's import of 65001:200 on: r1 sends r2 one ROUTE-REFRESH over both,
  the one of the import.
- Cold start: write memory and r1's daemons again: RED's route as the
  live edits left it, the base without r2's route.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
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
from tenant_neighbor_lib import has_route

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "leak"
MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R2 = "10.0.12.2"
NET3 = "203.0.113.3/32"
NET4 = "203.0.113.4/32"
R2_RED = ("65002:1", "10.2.2.0/24")
R2_BLUE = ("65002:2", "10.2.4.0/24")
RED_RD = "65001:1"
EXPORT_NH = "10.0.12.99"
EXPORT_NH_OTHER = "10.0.12.98"

TENANTS = [
    ("RED", "red", "10.0.3.1", "10.0.3.3", 65003),
    ("BLUE", "blue", "10.0.4.1", "10.0.4.4", 65004),
]

LEAK = {"RED": {}, "BLUE": {}}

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


def rd(number):
    return {"as2": {"administrator": 65001, "assigned-number": number}}


def rts(*numbers):
    return {"as2": [{"global-admin": 65001, "local-admin": n} for n in numbers]}


def red_export(**more):
    "RED's export: RD 65001:1, route target 65001:101, label 101."
    out = {
        "export-to-vpn": True,
        "export-route-distinguisher": rd(1),
        "export-route-target": rts(101),
        "export-label": 101,
    }
    out.update(more)
    return out


def services():
    entries = []
    for name, vrf, rid, ce, asn in TENANTS:
        bgp = {
            "router-id": rid,
            "ebgp-requires-policy": False,
            "neighbor-defaults": {"timers": {"connect-retry": 1}},
            "neighbor": [{"address": ce, "remote-as": asn}],
        }
        if LEAK[name]:
            bgp["address-family"] = {"ipv4-unicast": {"vpn-leaking": LEAK[name]}}
        entries.append({"name": name, "vrf": vrf, "frr-bgp:bgp": bgp})
    return {"frr-services:services": {"l3vpn": entries}}


def commit_leak(r1, **leaks):
    "The vpn-leaking of the tenants named in one commit, the services replaced whole."
    for name, vpn in leaks.items():
        LEAK[name] = dict(vpn)
    edit_ok(r1, "replace", SERVICES, keeping_default(r1, services()))


def base_merge(r1, data):
    edit_ok(r1, "merge", BGP, {MODULE: data})


@pytest.fixture(scope="module")
def tgen(request):
    "As test_bgp_model_vpn_leaking.py: r1 with bgpd --model, the VRFs after the start."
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
    for vrf, table, device, address in (
        ("red", 10, "r1-eth1", "10.0.3.1/24"),
        ("blue", 20, "r1-eth2", "10.0.4.1/24"),
    ):
        r1.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
        r1.cmd_raises("ip link set %s up" % vrf)
        r1.cmd_raises("ip link set %s master %s" % (device, vrf))
        r1.cmd_raises("ip link set %s up" % device)
        r1.cmd_raises("ip addr replace %s dev %s" % (address, device))
    yield tgen
    tgen.stop_topology()


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tuple(tgen.gears[name] for name in ("r1", "r2", "r3", "r4"))


def vpn_paths(router, rd_text, prefix):
    "The paths of prefix under rd_text in router's VPN table, None: no answer."
    out = router.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (rd_text, prefix))
    if out is None:
        return None
    return out.get(rd_text, {}).get("paths", [])


def red_next_hop(r1, next_hop):
    """A check: RED's route in r1's VPN table has next_hop and no mark of
    next hop self, or (None) the mark."""

    def check():
        paths = vpn_paths(r1, RED_RD, NET3)
        if paths is None or len(paths) != 1:
            return "r1 has %s paths of RED's route" % (paths and len(paths))
        mark = paths[0].get("announceNexthopSelf", False)
        if mark != (next_hop is None):
            return "r1: RED's route announces next hop self: %s" % mark
        if next_hop is None:
            return None
        got = [nh.get("ip") for nh in paths[0].get("nexthops", [])]
        return None if got == [next_hop] else "r1: RED's route has %s" % got

    return check


def base_has(r1, present):
    "A check: r2's route 10.2.2.0/24 in the base's IPv4 unicast table, or not."

    def check():
        out = r1.vtysh_json("show bgp ipv4 unicast json")
        if out is None or "routes" not in out:
            return "r1 printed no table of the base"
        if (R2_RED[1] in out["routes"]) == present:
            return None
        return "the base %s %s" % ("lacks" if present else "has", R2_RED[1])

    return check


def refreshes_to_r2(r1):
    """The ROUTE-REFRESH messages r1 sent r2, once r1's output queue toward
    r2 is empty: bgpd counts a message when it writes it, and a message
    it queued must be counted before the count says what it asked. None
    where bgpd did not show r2."""

    def drained():
        out = r1.vtysh_json("show bgp neighbors %s json" % R2)
        if out is None or R2 not in out:
            return "r1 did not show its neighbor r2"
        depth = out[R2].get("messageStats", {}).get("depthOutq")
        return None if depth == 0 else "r1's queue toward r2 holds %s" % depth

    wait_for(drained, "r1's output toward r2")
    out = r1.vtysh_json("show bgp neighbors %s json" % R2)
    if out is None or R2 not in out:
        return None
    return out[R2].get("messageStats", {}).get("routeRefreshSent")


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_instances_come_up(tgen):
    r1, r2, r3, _ = routers(tgen)
    base_merge(r1, INSTANCE)
    commit_leak(r1, RED=red_export())
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(established(r3, "10.0.3.1"), "r3 never reached RED", count=90)
    wait_for(has_route(r1, NET3, vrf="red"), "RED lacks r3's route")
    wait_for(red_next_hop(r1, None), "RED's route in r1's VPN table")


def test_export_next_hop_live(tgen):
    """export-next-hop set, changed with the label in one commit, unset and
    set again: RED's route has the next hop of the tree each time."""
    r1, _, _, _ = routers(tgen)
    commit_leak(r1, RED=red_export(**{"export-next-hop": EXPORT_NH}))
    wait_for(red_next_hop(r1, EXPORT_NH), "export-next-hop set")

    commit_leak(
        r1, RED=red_export(**{"export-next-hop": EXPORT_NH_OTHER, "export-label": 111})
    )
    wait_for(red_next_hop(r1, EXPORT_NH_OTHER), "export-next-hop and label changed")

    commit_leak(r1, RED=red_export())
    wait_for(red_next_hop(r1, None), "export-next-hop unset")

    commit_leak(r1, RED=red_export(**{"export-next-hop": EXPORT_NH}))
    wait_for(red_next_hop(r1, EXPORT_NH), "export-next-hop set again")


def test_replay_by_interest(tgen):
    """Without retain-all: a staged import route target in BLUE changes no
    interest, BLUE's import of 65001:200 does: no ROUTE-REFRESH to r2 when
    the staged commit is in, exactly one when BLUE has r2's route. bgpd
    asks the peers at the end of the commit's apply, before mgmtd answers
    the commit, so the count read after a commit (refreshes_to_r2()) holds
    what it asked."""
    r1, _, _, _ = routers(tgen)
    # retain-all off asks r2 for nothing, the prune is local
    base_merge(r1, {"address-family": {"ipv4-vpn": {"retain-all-vpn-routes": False}}})
    wait_for(
        lambda: (
            None if vpn_paths(r1, "65002:9", "10.2.9.0/24") == [] else "not pruned"
        ),
        "the prune of retain-all off",
    )
    before = refreshes_to_r2(r1)
    assert before is not None, "r1 did not show its neighbor r2"
    commit_leak(r1, BLUE={"import-route-target": rts(777)})
    got = refreshes_to_r2(r1)
    assert got == before, "the staged target: %s refreshes to r2, not %d" % (
        got,
        before,
    )
    commit_leak(r1, BLUE={"import-from-vpn": True, "import-route-target": rts(200)})

    def blue_has():
        out = r1.vtysh_json("show bgp vrf blue ipv4 unicast json")
        if out is None or "routes" not in out:
            return "r1 printed no table of BLUE"
        return None if R2_BLUE[1] in out["routes"] else "BLUE lacks %s" % R2_BLUE[1]

    wait_for(blue_has, "r2's route in BLUE")
    got = refreshes_to_r2(r1)
    assert got == before + 1, "r1 sent r2 %s refreshes, not %d" % (got, before + 1)
    commit_leak(r1, BLUE={})
    edit_ok(r1, "delete", BGP + "/address-family/ipv4-vpn/retain-all-vpn-routes")


def test_base_import_and_removed(tgen):
    """import-from-vpn of the base: r2's route in its unicast table; the
    vpn-leaking of the base removed: gone, as a cold start without it."""
    r1, _, _, _ = routers(tgen)
    base_merge(
        r1,
        {
            "address-family": {
                "ipv4-unicast": {
                    "vpn-leaking": {
                        "import-from-vpn": True,
                        "import-route-target": rts(100),
                    }
                }
            }
        },
    )
    wait_for(base_has(r1, True), "r2's route in the base")
    edit_ok(r1, "delete", BGP + "/address-family/ipv4-unicast/vpn-leaking")
    wait_for(base_has(r1, False), "r2's route left in the base")


def test_cold_start(tgen):
    """write memory and r1's daemons again: RED's route with the export
    next hop, the base without r2's route."""
    r1, r2, r3, _ = routers(tgen)
    try:
        assert "[OK]" in r1.vtysh_cmd("write memory")
        r1.stop()
        r1.net.skip_remove_ips = True
        r1.start()
        config_loads_ok(r1)
        wait_for(backend(r1), "bgpd did not come back")
        wait_for(established(r2, R1), "r2 after the cold start", count=90)
        wait_for(established(r3, "10.0.3.1"), "r3 after the cold start", count=90)
        wait_for(red_next_hop(r1, EXPORT_NH), "RED's route after the cold start", 90)
        wait_for(base_has(r1, False), "the base after the cold start")
    finally:
        with open(os.path.join(CWD, TOPOLOGY, "r1", "frr.conf")) as conf:
            write_file(r1, "/etc/frr/frr.conf", conf.read())


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
