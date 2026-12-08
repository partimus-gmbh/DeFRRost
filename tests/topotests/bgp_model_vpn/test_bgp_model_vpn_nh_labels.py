#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The labels a bgpd --model exports per next hop, against what zebra
forwards: the label r2 holds for a route of RED is the one zebra has an
MPLS entry for, to the gateway the route resolves through now.

Topology: r1 runs bgpd --model, l3vpn default AS 65001 with r2 (classic PE, AS 65002,
eBGP, leak/r2) as its VPN neighbor on r1-eth0. The tenant RED (VRF red,
r1-eth1) exports with export-label-allocation per-next-hop and export-label
101 (the label of a route that cannot have one of its own). Its CE r3
(nhlabel/r3) has 10.0.3.3 and 10.0.3.30 on the link and announces NET3 with
its own next hop and NETR with the next hop 192.0.2.50, which r1 reaches
through a kernel route in red (RED's session to r3 skips the connected
check for that). NET3 and NETR share the entry of the gateway 10.0.3.3.

- The gateway of a valid next hop changes (192.0.2.50 through 10.0.3.30):
  NETR has the label of the new gateway, zebra forwards it there, and
  NET3 keeps its label to 10.0.3.3. Back: NETR shares NET3's label again
  and zebra has no entry left to 10.0.3.30.
- The next hop resolves through both gateways (ECMP) and stays valid: NETR
  has the label 101, as a first export gives it; single again: NETR's label
  per next hop.
- The label manager session alone closes and connects again: zebra still
  forwards 101 into red and every label r2 holds, and holds no entry of an
  old label.
- zebra is away for longer than bgpd's fast reconnection to its ordinary
  session (30 tries a second apart, then every 5 s, lib/zclient.c), so the
  label manager session is back first: once both are back, zebra forwards
  every label r2 holds.
"""

import json
import os
import sys
import time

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
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R2 = "10.0.12.2"
R3 = "10.0.3.3"
G1 = "10.0.3.3"
G2 = "10.0.3.30"
NET3 = "203.0.113.3/32"
NETR = "198.51.100.0/24"
NETR_NH = "192.0.2.50/32"
RED_RD = "65001:1"
FALLBACK = 101
# longer than the fast reconnection of the ordinary session (30 s)
ZEBRA_AWAY_S = 45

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
            },
        }
    ],
}

RED = {
    "name": "RED",
    "vrf": "red",
    "frr-bgp:bgp": {
        "router-id": "10.0.3.1",
        "ebgp-requires-policy": False,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": [{"address": R3, "remote-as": 65003, "connected-check": False}],
        "address-family": {
            "ipv4-unicast": {
                "vpn-leaking": {
                    "export-to-vpn": True,
                    "export-route-distinguisher": {
                        "as2": {"administrator": 65001, "assigned-number": 1}
                    },
                    "export-route-target": {
                        "as2": [{"global-admin": 65001, "local-admin": 101}]
                    },
                    "export-label": FALLBACK,
                    "export-label-allocation": "per-next-hop",
                }
            }
        },
    },
}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model, r2 from leak/, r3 from nhlabel/."
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        topology = "nhlabel" if name == "r3" else "leak"
        conf = os.path.join(CWD, topology, name, "frr.conf")
        if name == "r1":
            router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
        else:
            router.load_frr_config(conf, extra_daemons=["bgpd"])
    tgen.start_router()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add red type vrf table 10")
    r1.cmd_raises("ip link set red up")
    r1.cmd_raises("ip link set r1-eth1 master red")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.cmd_raises("ip addr replace 10.0.3.1/24 dev r1-eth1")
    kernel_route(r1, G1)
    yield tgen
    tgen.stop_topology()


def kernel_route(r1, *gateways):
    "r1's kernel route in red to NETR's next hop, through the gateways."
    hops = " ".join("nexthop via %s dev r1-eth1" % gw for gw in gateways)
    r1.cmd_raises("ip route replace %s table 10 %s" % (NETR_NH, hops))


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tuple(tgen.gears[name] for name in ("r1", "r2", "r3"))


def vtysh_json(router, cmd):
    "The JSON of cmd at router; None where the daemon did not answer."
    try:
        out = json.loads(router.vtysh_cmd(cmd) or "null")
    except ValueError:
        return None
    return out if isinstance(out, (dict, list)) else None


def r2_label(r2, prefix):
    """r2's one label of RED's prefix, or the reason there is none: no
    answer, not exactly one path, not exactly one label."""
    out = vtysh_json(r2, "show bgp ipv4 vpn rd %s %s json" % (RED_RD, prefix))
    if out is None:
        return None, "r2 did not answer"
    paths = out.get(RED_RD, {}).get("paths", [])
    if len(paths) != 1:
        return None, "r2 has %d paths of %s" % (len(paths), prefix)
    labels = paths[0].get("remoteLabels") or []
    if len(labels) != 1:
        return None, "r2: %s has the labels %s" % (prefix, labels)
    return labels[0], None


def zebra_bgp_lsps(r1):
    """zebra's BGP MPLS entries at r1: in-label to the list of their next
    hops, each (gateway, interface); None where zebra did not answer."""
    out = vtysh_json(r1, "show mpls table json")
    if not isinstance(out, dict):
        return None
    lsps = {}
    for entry in out.values():
        hops = [
            (nh.get("nexthop"), nh.get("interface"))
            for nh in entry.get("nexthops", [])
            if nh.get("type", "").lower() == "bgp"
        ]
        if hops:
            lsps[entry.get("inLabel")] = hops
    return lsps


def forwarded(r1, r2, prefix, gateway):
    """A check: r2 has one label for prefix, and zebra's one entry of that
    label goes to gateway on r1-eth1."""

    def check():
        label, why = r2_label(r2, prefix)
        if why:
            return why
        lsps = zebra_bgp_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        if lsps.get(label) != [(gateway, "r1-eth1")]:
            return "r2 holds %s for %s, zebra forwards it %s, not to %s" % (
                label,
                prefix,
                lsps.get(label),
                gateway,
            )
        return None

    return check


def vrf_label(r1, label):
    "A check: zebra forwards label into red, and no other BGP label into red."

    def check():
        lsps = zebra_bgp_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        into_red = sorted(
            lbl for lbl, hops in lsps.items() if any(h == (None, "red") for h in hops)
        )
        if into_red != [label]:
            return "zebra forwards %s into red, not [%s]" % (into_red, label)
        return None

    return check


def no_lsp_to(r1, gateway):
    "A check: zebra has no BGP entry to gateway."

    def check():
        lsps = zebra_bgp_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        to_it = sorted(
            lbl for lbl, hops in lsps.items() if any(h[0] == gateway for h in hops)
        )
        return "zebra forwards %s to %s" % (to_it, gateway) if to_it else None

    return check


def only_held_to(r1, r2, gateway, prefixes):
    """A check: every BGP entry of zebra to gateway is a label r2 holds for
    one of prefixes (no entry of a label that went)."""

    def check():
        held = set()
        for prefix in prefixes:
            label, why = r2_label(r2, prefix)
            if why:
                return why
            held.add(label)
        lsps = zebra_bgp_lsps(r1)
        if lsps is None:
            return "zebra did not answer"
        to_it = set(
            lbl for lbl, hops in lsps.items() if any(h[0] == gateway for h in hops)
        )
        if not to_it <= held:
            return "zebra forwards %s to %s, r2 holds %s" % (
                sorted(to_it),
                gateway,
                sorted(held),
            )
        return None

    return check


def same_label(r2, prefixes, same=True):
    "A check: r2 holds one label for all prefixes (same), or a label each."

    def check():
        labels = []
        for prefix in prefixes:
            label, why = r2_label(r2, prefix)
            if why:
                return why
            labels.append(label)
        if (len(set(labels)) == 1) == same:
            return None
        return "r2 holds the labels %s for %s" % (labels, prefixes)

    return check


def labels_at_r2(r2, prefix, want):
    "A check: r2 holds want for prefix."

    def check():
        label, why = r2_label(r2, prefix)
        if why:
            return why
        return None if label == want else "r2 holds %s for %s" % (label, prefix)

    return check


def all_of(*checks):
    def check():
        for one in checks:
            result = one()
            if result:
                return result
        return None

    return check


def steady(r1, r2):
    "Both routes of RED at r2, each with a label zebra forwards to 10.0.3.3."
    return all_of(
        forwarded(r1, r2, NET3, G1),
        forwarded(r1, r2, NETR, G1),
        same_label(r2, (NET3, NETR)),
        only_held_to(r1, r2, G1, (NET3, NETR)),
        no_lsp_to(r1, G2),
        vrf_label(r1, FALLBACK),
    )


def test_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_instances_come_up(tgen):
    r1, r2, r3 = routers(tgen)
    edit_ok(r1, "merge", BGP, {MODULE: INSTANCE})
    edit_ok(
        r1,
        "replace",
        SERVICES,
        keeping_default(r1, {"frr-services:services": {"l3vpn": [RED]}}),
    )
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(established(r3, "10.0.3.1"), "r3 never reached RED", count=90)
    wait_for(steady(r1, r2), "RED's routes at r2 and in zebra", count=90)


def test_gateway_change_rebinds(tgen):
    """NETR's next hop resolves through 10.0.3.30 now and stays valid: NETR
    has a label of its own that zebra forwards to 10.0.3.30, NET3 keeps its
    label to 10.0.3.3. Back through 10.0.3.3: as before."""
    r1, r2, _ = routers(tgen)
    net3, why = r2_label(r2, NET3)
    assert why is None, why
    kernel_route(r1, G2)
    wait_for(
        all_of(
            forwarded(r1, r2, NETR, G2),
            forwarded(r1, r2, NET3, G1),
            labels_at_r2(r2, NET3, net3),
            same_label(r2, (NET3, NETR), same=False),
            only_held_to(r1, r2, G1, (NET3,)),
        ),
        "NETR's label after the gateway changed",
    )
    kernel_route(r1, G1)
    wait_for(steady(r1, r2), "NETR's label after the gateway changed back")


def test_ecmp_change_falls_back(tgen):
    """NETR's next hop resolves through both gateways and stays valid: NETR
    has the label 101, zebra no entry to 10.0.3.30; single again: as
    before."""
    r1, r2, _ = routers(tgen)
    kernel_route(r1, G1, G2)
    wait_for(
        all_of(
            labels_at_r2(r2, NETR, FALLBACK),
            forwarded(r1, r2, NET3, G1),
            only_held_to(r1, r2, G1, (NET3,)),
            no_lsp_to(r1, G2),
            vrf_label(r1, FALLBACK),
        ),
        "NETR's label through two gateways",
    )
    kernel_route(r1, G1)
    wait_for(steady(r1, r2), "NETR's label through one gateway again")


def reconnects(r1):
    out = vtysh_json(r1, "show bgp labelpool summary json")
    return None if out is None else out.get("reconnects")


def test_label_manager_reconnect(tgen):
    """The label manager session alone closes and connects again: zebra
    forwards 101 into red and every label r2 holds, and no label that
    went."""
    r1, r2, _ = routers(tgen)
    before = reconnects(r1)
    assert before is not None, "bgpd did not answer"
    r1.vtysh_cmd("test bgp zebra label-manager reconnect")

    def connected_again():
        got = reconnects(r1)
        return None if got is not None and got > before else "reconnects %s" % got

    wait_for(connected_again, "the label manager did not connect again")
    wait_for(steady(r1, r2), "RED's labels after the label manager came back")


def test_zebra_away_long(tgen):
    """zebra stopped for longer than the fast reconnection of the ordinary
    session, then started: zebra forwards every label r2 holds."""
    r1, r2, _ = routers(tgen)
    r1.net.killRouterDaemons(["zebra"])
    # the length of the outage is the case: the ordinary session falls back
    # to its slow reconnection, the label manager's stays at a second
    time.sleep(ZEBRA_AWAY_S)
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "r1: starting zebra: %s" % error
    kernel_route(r1, G1)
    wait_for(steady(r1, r2), "RED's labels after zebra came back", count=120)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
