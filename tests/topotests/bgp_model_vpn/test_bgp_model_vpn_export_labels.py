#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The VPN leaking from the tree,
each case observed where it shows: r2's VPN table (RD, route target, label,
next hop), the CEs, r1's tables and zebra's forwarding state.

Topology ibgp_pe/: r1 runs bgpd --model, base AS 65001 with r2 (PE, AS
65001, iBGP: it keeps the next hop r1 announces) as its VPN neighbor on
r1-eth0. The tenants RED (VRF red, r1-eth1) and BLUE (VRF blue, r1-eth2)
with their CEs r3 (NET3) and r4 (NET4). r2 originates 10.2.2.0/24 (route
target 65001:100), 10.2.4.0/24 (65001:200) and 10.2.9.0/24 (65001:999).

- Export-next-hop set after the export ran without one: r2 has
  RED's route with the export next hop, not r1's address; unset: r1's
  address; set again: the export next hop.
- The base's import from the VPN is in
  test_bgp_model_vpn_base_import.py: an import from the iBGP peer r2 is never
  valid here (no labelled path to its next hop), so zebra never had it.
- BLUE exports with an automatic label (a chunk of the pool
  with free labels); zebra stops; RED exports with export-label auto: no
  label is granted while zebra is away, RED's route waits and is not at
  r2; zebra back: RED's route at r2 with a label of the pool.
- RED exports with a manual label inside the chunk the pool
  holds for BLUE's automatic label: RED's route at r2 with that label, and
  zebra forwards it into red, as a cold start (where the reservation
  comes first) has it.
- The rule (labels below 16): export-label 15 and 1 refused, with bgpd
  running and stopped (the text is libyang's, not asserted: the commit is
  refused and the configuration unchanged).
- A tenant that leaks needs the BGP of vrf default with its AS: both
  tenants with an AS of their own (so no tenant takes the base's AS), BLUE
  with its leaking; removing the base's BGP is refused, and so is removing
  its AS alone (vrf default needs one), with bgpd running and stopped.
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
from lib.mgmt_edit import (
    config_loads_ok,
    edit_refused,
    edits_ok,
    edits_refused,
    type_edits,
)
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

VRF = "/frr-vrf:vrf"

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "ibgp_pe"
MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R2 = "10.0.12.2"
R3 = "10.0.3.3"
NET3 = "203.0.113.3/32"
NET4 = "203.0.113.4/32"
RED_RD = "65001:1"
BLUE_RD = "65001:2"
EXPORT_NH = "10.0.12.99"

# the texts of bgpd/bgp_model.h
NO_BASE = (
    "VPN leaking goes through the VPN table of vrf default: "
    "write its BGP with its autonomous-system"
)
NO_BASE_AS = (
    "vrf default: the BGP of vrf default needs an AS: " "write autonomous-system in it"
)

TENANTS = [
    ("RED", "red", "10.0.3.1", R3, 65003),
    ("BLUE", "blue", "10.0.4.1", "10.0.4.4", 65004),
]

# the vpn-leaking of IPv4 unicast of each tenant, and whether the tenants
# write an AS of their own (65001, the base's)
LEAK = {"RED": {}, "BLUE": {}}
OWN_AS = [False]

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


def rd(number):
    return {"as2": {"administrator": 65001, "assigned-number": number}}


def rts(*numbers):
    return {"as2": [{"global-admin": 65001, "local-admin": n} for n in numbers]}


def export(number=1, rt=101, label=101, **more):
    out = {
        "export-to-vpn": True,
        "export-route-distinguisher": rd(number),
        "export-route-target": rts(rt),
        "export-label": label,
    }
    out.update(more)
    return out


def services(leak=None):
    "The tenants with the leaking leak (LEAK where None)."
    leak = LEAK if leak is None else leak
    entries = []
    for name, vrf, rid, ce, asn in TENANTS:
        bgp = {
            "router-id": rid,
            "ebgp-requires-policy": False,
            "neighbor-defaults": {"timers": {"connect-retry": 1}},
            "neighbor": [{"address": ce, "remote-as": asn}],
        }
        if OWN_AS[0]:
            bgp["autonomous-system"] = 65001
        if leak[name]:
            bgp["address-family"] = {"ipv4-unicast": {"vpn-leaking": leak[name]}}
        entries.append({"name": name, "linux-vrf": vrf, "frr-bgp:bgp": bgp})
    return {"frr-vrf:vrf": entries}


def commit_leak(r1, **leaks):
    for name, vpn in leaks.items():
        LEAK[name] = dict(vpn)
    edits_ok(r1, keeping_default(r1, services()))


def base_replace(r1, vpn=None):
    "The base instance whole: INSTANCE, with the vpn-leaking vpn of IPv4 unicast."
    data = dict(INSTANCE)
    if vpn:
        data["address-family"] = {"ipv4-unicast": {"vpn-leaking": vpn}}
    edits_ok(
        r1, [("replace", BGP, {MODULE: data})] + type_edits("default", {MODULE: data})
    )


@pytest.fixture(scope="module")
def tgen(request):
    "As test_bgp_model_vpn_leaking.py, from ibgp_pe/."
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
    "The paths of prefix under rd_text in router's VPN table ([] none, None no answer)."
    out = router.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (rd_text, prefix))
    if out is None:
        return None
    return out.get(rd_text, {}).get("paths", [])


def pool_chunks(r1):
    "The chunks of r1's label pool, (first, last) each."
    try:
        out = json.loads(r1.vtysh_cmd("show bgp labelpool chunks json"))
    except ValueError:
        return []
    if not isinstance(out, list):
        return []
    return [(chunk["first"], chunk["last"]) for chunk in out]


def r2_path(r2, rd_text, prefix):
    "r2's one path of prefix under rd_text, or the reason there is none."
    paths = vpn_paths(r2, rd_text, prefix)
    if paths is None:
        return None, "r2 did not answer"
    if len(paths) != 1:
        return None, "r2 has %d paths of %s %s" % (len(paths), rd_text, prefix)
    return paths[0], None


def at_r2(r2, rd_text, prefix, present=True, labels=None, pool_of=None, next_hop=None):
    """A check: r2 has prefix under rd_text once, with labels (a list) or one
    label of the pool of the router pool_of, and next_hop, each where
    given; or has none."""

    def check():
        if not present:
            paths = vpn_paths(r2, rd_text, prefix)
            if paths is None:
                return "r2 did not answer"
            return None if not paths else "r2 has %s %s" % (rd_text, prefix)
        path, why = r2_path(r2, rd_text, prefix)
        if why:
            return why
        got = path.get("remoteLabels") or []
        if labels is not None and got != labels:
            return "r2: %s %s has the labels %s, not %s" % (
                rd_text,
                prefix,
                got,
                labels,
            )
        if pool_of is not None:
            chunks = pool_chunks(pool_of)
            if len(got) != 1 or not any(lo <= got[0] <= hi for lo, hi in chunks):
                return "r2: %s %s has the labels %s, not one of %s" % (
                    rd_text,
                    prefix,
                    got,
                    chunks,
                )
        if next_hop is not None:
            hops = [nh.get("ip") for nh in path.get("nexthops", [])]
            if hops != [next_hop]:
                return "r2: %s %s has the next hops %s, not %s" % (
                    rd_text,
                    prefix,
                    hops,
                    next_hop,
                )
        return None

    return check


def zebra_vrf_labels(r1, vrf):
    "The in-labels of zebra's BGP forwarding entries into the VRF device vrf."
    out = r1.vtysh_json("show mpls table json")
    if out is None:
        return None
    found = []
    for entry in out.values():
        for nexthop in entry.get("nexthops", []):
            if (
                nexthop.get("type", "").lower() == "bgp"
                and nexthop.get("interface") == vrf
                and not nexthop.get("nexthop")
            ):
                found.append(entry.get("inLabel"))
    return found


def label_wait(r1):
    out = r1.vtysh_json("show bgp vrf red ipv4 unicast route-leak json") or {}
    return out.get("labelExport", {}).get("exportWaitingFor")


def r2_label(r2, rd_text, prefix):
    path, _ = r2_path(r2, rd_text, prefix)
    labels = (path or {}).get("remoteLabels") or []
    return labels[0] if len(labels) == 1 else None


def all_of(*checks):
    def check():
        for one in checks:
            result = one()
            if result:
                return result
        return None

    return check


def test_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_instances_come_up(tgen):
    r1, r2, r3, r4 = routers(tgen)
    base_replace(r1)
    commit_leak(r1, RED=export(), BLUE=export(2, 201, 102))
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(established(r3, "10.0.3.1"), "r3 never reached RED", count=90)
    wait_for(established(r4, "10.0.4.1"), "r4 never reached BLUE", count=90)
    wait_for(at_r2(r2, RED_RD, NET3, labels=[101]), "RED at r2")
    wait_for(at_r2(r2, BLUE_RD, NET4, labels=[102]), "BLUE at r2")


def test_export_next_hop_at_r2(tgen):
    """Export-next-hop set after an export without one, unset,
    set again: r2 has RED's route with the next hop of the tree, r1's
    address where it names none."""
    r1, r2, _, _ = routers(tgen)
    wait_for(at_r2(r2, RED_RD, NET3, next_hop=R1), "RED at r2 with r1's address")
    commit_leak(r1, RED=export(**{"export-next-hop": EXPORT_NH}))
    wait_for(at_r2(r2, RED_RD, NET3, next_hop=EXPORT_NH), "export-next-hop set at r2")
    commit_leak(r1, RED=export())
    wait_for(at_r2(r2, RED_RD, NET3, next_hop=R1), "export-next-hop unset at r2")
    commit_leak(r1, RED=export(**{"export-next-hop": EXPORT_NH}))
    wait_for(at_r2(r2, RED_RD, NET3, next_hop=EXPORT_NH), "set again at r2")
    commit_leak(r1, RED=export())
    wait_for(at_r2(r2, RED_RD, NET3, next_hop=R1), "unset again at r2")


def test_zebra_away_no_new_label(tgen):
    """BLUE's automatic label gives the pool a chunk with free
    labels; zebra stops; RED exports with export-label auto: RED waits for
    its label and is neither in r1's VPN table nor at r2; zebra back:
    RED at r2 with a label of the pool."""
    r1, r2, _, _ = routers(tgen)
    commit_leak(r1, BLUE=export(2, 201, "auto"))
    wait_for(at_r2(r2, BLUE_RD, NET4, pool_of=r1), "BLUE's automatic label at r2")
    commit_leak(r1, RED=export(**{"export-to-vpn": False}))
    wait_for(at_r2(r2, RED_RD, NET3, present=False), "RED's export off")
    assert pool_chunks(r1), "the pool holds no chunk"

    r1.net.killRouterDaemons(["zebra"])
    commit_leak(r1, RED=export(label="auto"))

    def waits():
        got = label_wait(r1)
        return None if got == "label" else "RED's export waits for %s" % got

    wait_for(waits, "RED's export does not wait for its label")
    assert vpn_paths(r1, RED_RD, NET3) == [], "RED's route published without zebra"
    assert at_r2(r2, RED_RD, NET3, present=False)() is None, "RED at r2 without zebra"

    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "r1: starting zebra: %s" % error
    wait_for(at_r2(r2, RED_RD, NET3, pool_of=r1), "RED at r2 after zebra", count=90)
    commit_leak(r1, RED=export(), BLUE=export(2, 201, 102))
    wait_for(at_r2(r2, RED_RD, NET3, labels=[101]), "RED's label 101 again", count=90)
    wait_for(at_r2(r2, BLUE_RD, NET4, labels=[102]), "BLUE's label 102 again", count=90)


def test_manual_label_in_own_chunk(tgen):
    """RED's manual label is the last of the chunk that holds
    BLUE's automatic label: RED at r2 with it, and zebra forwards it into
    red."""
    r1, r2, _, _ = routers(tgen)
    commit_leak(r1, BLUE=export(2, 201, "auto"))
    wait_for(at_r2(r2, BLUE_RD, NET4, pool_of=r1), "BLUE's automatic label at r2")
    blue = r2_label(r2, BLUE_RD, NET4)
    chunk = [c for c in pool_chunks(r1) if c[0] <= blue <= c[1]]
    assert chunk, "no chunk of the pool holds BLUE's label %s" % blue
    label = chunk[0][1]
    assert label != blue, "BLUE's label is the last of its chunk"

    commit_leak(r1, RED=export(label=label))
    wait_for(at_r2(r2, RED_RD, NET3, labels=[label]), "RED with its label in the chunk")

    def forwarded():
        got = zebra_vrf_labels(r1, "red")
        return None if got == [label] else "zebra forwards %s into red" % got

    wait_for(forwarded, "zebra's VRF label of red")
    commit_leak(r1, RED=export(), BLUE=export(2, 201, 102))
    wait_for(at_r2(r2, RED_RD, NET3, labels=[101]), "RED's label 101 again")
    wait_for(at_r2(r2, BLUE_RD, NET4, labels=[102]), "BLUE's label 102 again")


def asserting(check, what):
    "check as a callback of edit_refused(), which asserts by itself."

    def run():
        result = check()
        assert result is None, "%s: %s" % (what, result)

    return run


def label_refused(r1, label, unchanged=None):
    """RED's export with label refused by its type: libyang finds no member
    of the union (a number of 16 or more, or auto) that takes it.
    edit_refused() asserts that the running and candidate configurations
    stay."""
    leak = {name: dict(vpn) for name, vpn in LEAK.items()}
    leak["RED"] = export(label=label)
    edits_refused(
        r1,
        keeping_default(r1, services(leak)),
        'Invalid union value "%d"' % label,
        [VRF],
        unchanged,
    )


def base_as_refused(r1, unchanged=None):
    "Removing the base's BGP while BLUE leaks, and removing its AS alone."
    edit_refused(r1, "delete", BGP, None, NO_BASE, BGP, unchanged)
    edit_refused(
        r1, "delete", BGP + "/autonomous-system", None, NO_BASE_AS, BGP, unchanged
    )


def test_refused_with_bgpd(tgen):
    """The rule: export-label 15 and 1 refused. The tenants with an AS of
    their own, BLUE leaking: the base's BGP cannot go, since a tenant that
    leaks needs it, nor its AS alone. RED stays at r2 with its label."""
    r1, r2, _, _ = routers(tgen)
    red_stays = asserting(at_r2(r2, RED_RD, NET3, labels=[101]), "RED changed")
    for label in (15, 1):
        label_refused(r1, label, red_stays)
    OWN_AS[0] = True
    commit_leak(r1)
    base_as_refused(r1, red_stays)


# the sessions of r1's peers before bgpd stops, for its start
BEFORE_STOP = {}


def peers_of(r2, r3, r4):
    return ((r2, R1), (r3, "10.0.3.1"), (r4, "10.0.4.1"))


def test_refused_while_bgpd_is_away(tgen):
    "The same refusals with bgpd stopped; bgpd back: the leaking as before."
    r1, r2, r3, r4 = routers(tgen)
    BEFORE_STOP.update(sessions_before(peers_of(r2, r3, r4)))
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    for label in (15, 1):
        label_refused(r1, label)
    base_as_refused(r1)

    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_sessions_back(peers_of(r2, r3, r4), BEFORE_STOP)
    wait_for(at_r2(r2, RED_RD, NET3, labels=[101]), "RED after bgpd's start", 90)
    wait_for(at_r2(r2, BLUE_RD, NET4, labels=[102]), "BLUE after bgpd's start", 90)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
