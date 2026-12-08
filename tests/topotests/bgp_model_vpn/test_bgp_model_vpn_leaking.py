#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A bgpd --model applies the VPN leaking of a tenant from the tree
(vpn-leaking of ipv4-unicast: export-to-vpn, import-from-vpn, the export
RD, the route targets, the export label and its allocation, the export
next hop) and retain-all-vpn-routes of the base instance, through the
transition the classic commands use, inside the one apply of a commit.

Topology leak/: r1 runs bgpd --model, base instance AS 65001 with r2
(classic PE, AS 65002, eBGP) as its IPv4 and IPv6 VPN neighbor on
r1-eth0. The tenants RED (VRF red, r1-eth1) and BLUE (VRF blue, r1-eth2)
have no AS of their own; r3 (AS 65003, NET3) is RED's CE, r4 (AS 65004,
NET4) BLUE's. r2 originates 10.2.2.0/24 with RED's import route target
65001:100, 10.2.4.0/24 with BLUE's 65001:200 and 10.2.9.0/24 with
65001:999, which nobody imports.

Each promise is read where it shows: r2's VPN table (RD, route target,
label), r2's log of the VPN NLRIs it received (debug bgp updates in), r1's
VPN table, RED's table, the CEs' routes, r1's zebra (VRF RIB), r1's
route-leak show and bgpd's state text.

- export-to-vpn on, off, unset: r2 has NET3 under RED's RD with RED's
  route target and label, then none.
- import-from-vpn on, off, unset: RED, zebra's red and r3 have r2's route,
  then none. The import is valid only with mpls-forwarding on r1-eth0 (an
  eBGP VPN peer on a connected next hop, bgp_isvalid_nexthop_for_ebgp()):
  all-instances/interface[r1-eth0]/mpls-forwarding on, off, unset at r3
  and zebra.
- One commit with the label changed: r2 receives NET3 once and no
  withdrawal; the RD changed: one withdrawal of the old RD, one
  announcement of the new; RD, route target and label in one commit: the
  same. The session and its capabilities are fixed (decision of the
  scope line: counts only there).
- export-next-hop set and unset, at r1's VPN table (r2 is an eBGP peer and
  gets r1's address whatever the export next hop).
- export-label auto, per-vrf written and per-next-hop: a label of the pool
  at r2 and zebra's per-VRF entry for it; per-next-hop is refused (not
  built) and changes nothing.
- retain-all-vpn-routes unset (true), false, true: r1's VPN table holds
  10.2.9.0/24, then not (the prune), then again; the imported route stays.
  Imports of RED and BLUE added in one commit without retain-all: both
  routes come back to r1 and to the CEs.
- zebra away, label auto: nothing at r2, the route-leak show waits for the
  label; zebra back: NET3 at r2 without a commit.
- Refusals with bgpd running and stopped: an export without an RD,
  two tenants with one RD, two tenants with one manual label,
  leaking in a view. The refusal of a leaking tenant without the BGP of
  l3vpn default is in test_bgp_model_vpn_export_labels.py, and the unit
  program tests/bgpd/test_bgp_model_vpn_rules holds it.
- Cold start: r2's VPN table, RED's imports and the CEs as before.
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
from lib.mgmt_edit import config_loads_ok, edit_ok, edit_refused
from lib.topogen import Topogen, get_topogen
from tenant_lib import (
    BASE,
    BGP,
    SERVICES,
    TOP,
    backend,
    blocks,
    established,
    keeping_default,
    tenant_path,
    wait_for,
    write_file,
)
from tenant_neighbor_lib import has_route, in_rib, log_length, log_since

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "leak"
MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R2 = "10.0.12.2"
R3 = "10.0.3.3"
R4 = "10.0.4.4"
NET3 = "203.0.113.3/32"
NET4 = "203.0.113.4/32"
# r2's VPN routes: to RED, to BLUE, to nobody
R2_RED = ("65002:1", "10.2.2.0/24")
R2_BLUE = ("65002:2", "10.2.4.0/24")
R2_NONE = ("65002:9", "10.2.9.0/24")
RED_RD = "65001:1"
BLUE_RD = "65001:2"

# the texts of bgpd/bgp_model.h
NOT_BUILT = "this setting is not built yet in bgpd, remove it from the configuration"
NOT_OF_FAMILY = (
    "bgpd has no such setting in this address family of this instance, "
    "remove it from the configuration"
)
NO_RD = "VPN export needs a configured RD: write export-route-distinguisher"
SHARED_RD = (
    "an RD names the routes of one instance (RFC 4364 section 4.2), so two "
    "instances cannot export with it"
)
SHARED_LABEL = (
    "a manual label leads to one VRF in zebra, so two instances cannot "
    "export with it"
)

# the name, VRF, router-id, CE and CE's AS of each tenant
TENANTS = [
    ("RED", "red", "10.0.3.1", R3, 65003),
    ("BLUE", "blue", "10.0.4.1", R4, 65004),
]

# the vpn-leaking of IPv4 unicast of each tenant as the tree has it now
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
    "An RD 65001:number of the case as2."
    return {"as2": {"administrator": 65001, "assigned-number": number}}


def rts(*numbers):
    "The route targets 65001:number of the case as2."
    return {"as2": [{"global-admin": 65001, "local-admin": n} for n in numbers]}


def export(number=1, rt=101, label=101, **more):
    "An export of RED-like shape: RD 65001:number, its route target and label."
    out = {
        "export-to-vpn": True,
        "export-route-distinguisher": rd(number),
        "export-route-target": rts(rt),
        "export-label": label,
    }
    out.update(more)
    return out


def imports(rt, **more):
    "An import of the route target 65001:rt."
    out = {"import-from-vpn": True, "import-route-target": rts(rt)}
    out.update(more)
    return out


def services():
    "The tenants as the tree has them, with their leaking (LEAK)."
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
    """The vpn-leaking of the tenants named (a dict each, {} for none) in
    one commit, the others as they are: the services replaced whole."""
    for name, vpn in leaks.items():
        LEAK[name] = dict(vpn)
    edit_ok(r1, "replace", SERVICES, keeping_default(r1, services()))


def base_merge(r1, data):
    edit_ok(r1, "merge", BGP, {MODULE: data})


def mpls_forwarding(r1, value):
    "mpls-forwarding of r1-eth0 in all-instances: True, False or None (no entry)."
    path = TOP + "/all-instances/interface[name='r1-eth0']"
    if value is None:
        edit_ok(r1, "delete", path)
    else:
        entry = {"name": "r1-eth0", "mpls-forwarding": value}
        edit_ok(r1, "merge", TOP, {MODULE: {"all-instances": {"interface": [entry]}}})


def retain(r1, value):
    "retain-all-vpn-routes of IPv4 VPN of the base: True, False or None (unset)."
    if value is None:
        edit_ok(r1, "delete", BGP + "/address-family/ipv4-vpn/retain-all-vpn-routes")
    else:
        base_merge(
            r1, {"address-family": {"ipv4-vpn": {"retain-all-vpn-routes": value}}}
        )


@pytest.fixture(scope="module")
def tgen(request):
    """r1 with bgpd --model, r2, r3 and r4 with a classic bgpd, from leak/.
    The VRFs of r1 are made after the start (a start flushes the addresses
    the test gives)."""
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


def vpn_paths(router, rd_text, prefix, afi="ipv4"):
    """The paths of prefix under the RD rd_text in router's VPN table ([] for
    none, None where the daemon did not answer)."""
    out = router.vtysh_json("show bgp %s vpn rd %s %s json" % (afi, rd_text, prefix))
    if out is None:
        return None
    return out.get(rd_text, {}).get("paths", [])


def pool_chunks(r1):
    "The label chunks of r1's label pool, (first, last) each ([] where bgpd did not answer)."
    try:
        out = json.loads(r1.vtysh_cmd("show bgp labelpool chunks json"))
    except ValueError:
        return []
    if not isinstance(out, list):
        return []
    return [(chunk["first"], chunk["last"]) for chunk in out]


def in_pool(label):
    "label lies in a chunk of r1's label pool: a label the pool gave, by its range."
    r1 = get_topogen().gears["r1"]
    return any(first <= label <= last for first, last in pool_chunks(r1))


def at_r2(r2, rd_text, prefix, rt=None, labels=None, present=True):
    """A check: r2 has prefix under rd_text once, with the route target
    65001:rt and the labels (a list, or "pool": one label of the pool, not
    a manual one of the tests), each where given; or has none."""

    def check():
        paths = vpn_paths(r2, rd_text, prefix)
        # a daemon that does not answer shows nothing, also no absence
        if paths is None:
            return "r2 did not answer for %s %s" % (rd_text, prefix)
        if not present:
            return None if not paths else "r2 has %s %s: %s" % (rd_text, prefix, paths)
        if len(paths) != 1:
            return "r2 has %d paths of %s %s" % (len(paths), rd_text, prefix)
        path = paths[0]
        got_rt = path.get("extendedCommunity", {}).get("string", "")
        if rt is not None and got_rt != "RT:65001:%d" % rt:
            return "r2: %s %s carries %r" % (rd_text, prefix, got_rt)
        got = path.get("remoteLabels")
        if labels == "pool":
            # by the pool's chunks, not by the manual values of the tests
            if not got or len(got) != 1 or not in_pool(got[0]):
                return "r2: %s %s has the labels %s, not one of the pool" % (
                    rd_text,
                    prefix,
                    got,
                )
        elif labels is not None and got != labels:
            return "r2: %s %s has the labels %s, not %s" % (
                rd_text,
                prefix,
                got,
                labels,
            )
        return None

    return check


def asserting(check, what):
    """check (None when it holds) as a callback of edit_refused(), which
    asserts by itself."""

    def run():
        result = check()
        assert result is None, "%s: %s" % (what, result)

    return run


def state_has(router, vrf, line, present=True):
    """A check: bgpd's state of the instance of vrf (BASE: the base
    instance) has line, or has it not (tenant_lib.blocks())."""
    key = BASE if vrf == BASE else "vrf %s" % vrf

    def check():
        if (line in blocks(router).get(key, [])) == present:
            return None
        return "%s: bgpd's state of %s %s %r" % (
            router.name,
            vrf,
            "lacks" if present else "has",
            line,
        )

    return check


def nlri_counts(r2, at, rd_text, prefix):
    """The announcements and withdrawals of prefix under rd_text that r2
    logged since the length at of its log (bgp_debug_rdpfxpath2str():
    "RD <rd> <prefix> ...", a withdrawal "rcvd UPDATE about ... --
    withdrawn")."""
    key = "RD %s %s " % (rd_text, prefix)
    lines = log_since(r2, at)
    announced = sum(1 for line in lines if ("rcvd " + key) in line)
    withdrawn = sum(
        1
        for line in lines
        if ("rcvd UPDATE about " + key) in line and "-- withdrawn" in line
    )
    return announced, withdrawn


# the route targets the barrier of BLUE gives its route, one more each time
BARRIER = [300]


def barrier(r1, r2):
    """Everything r1 sent r2 before this is at r2: BLUE's export (NET4)
    gets a new route target, and r2 has it (one session, in order)."""
    BARRIER[0] += 1
    vpn = dict(LEAK["BLUE"])
    vpn.update(export(2, BARRIER[0], 102))
    commit_leak(r1, BLUE=vpn)
    wait_for(at_r2(r2, BLUE_RD, NET4, rt=BARRIER[0]), "the barrier did not reach r2")


def counted(r2, at, rd_text, prefix, want):
    got = nlri_counts(r2, at, rd_text, prefix)
    assert got == want, "r2 received %s %s %s times (announced, withdrawn), not %s" % (
        rd_text,
        prefix,
        got,
        want,
    )


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tuple(tgen.gears[name] for name in ("r1", "r2", "r3", "r4"))


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_instances_come_up(tgen):
    r1, r2, r3, r4 = routers(tgen)
    base_merge(r1, INSTANCE)
    commit_leak(r1)
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(established(r3, "10.0.3.1"), "r3 never reached RED", count=90)
    wait_for(established(r4, "10.0.4.1"), "r4 never reached BLUE", count=90)
    wait_for(has_route(r1, NET3, vrf="red"), "RED lacks r3's route")
    wait_for(has_route(r1, NET4, vrf="blue"), "BLUE lacks r4's route")
    # r2's three routes in r1's VPN table (retain-all-vpn-routes unset):
    # the source of every import below
    for route in (R2_RED, R2_BLUE, R2_NONE):
        wait_for(r1_holds(r1, route), "r1 lacks r2's VPN route")
    # BLUE exports from here on: the barrier of the counts
    commit_leak(r1, BLUE=export(2, BARRIER[0], 102))
    wait_for(at_r2(r2, BLUE_RD, NET4, rt=BARRIER[0], labels=[102]), "BLUE at r2")


def test_export_on_off_unset(tgen):
    """export-to-vpn true: NET3 at r2 with RED's RD, route target and label,
    and the classic lines in bgpd's state; false and unset: none at r2, the
    RD stays configured."""
    r1, r2, _, _ = routers(tgen)
    commit_leak(r1, RED=export())
    wait_for(at_r2(r2, RED_RD, NET3, rt=101, labels=[101]), "RED's export at r2")
    for line in (
        "export vpn",
        "rd vpn export 65001:1",
        "rt vpn export 65001:101",
        "label vpn export 101",
    ):
        wait_for(state_has(r1, "red", line), "RED's export in bgpd")

    commit_leak(r1, RED=export(**{"export-to-vpn": False}))
    wait_for(at_r2(r2, RED_RD, NET3, present=False), "export-to-vpn false at r2")
    wait_for(state_has(r1, "red", "export vpn", False), "export false in bgpd")
    wait_for(state_has(r1, "red", "rd vpn export 65001:1"), "the RD without the export")

    unset = export()
    del unset["export-to-vpn"]
    commit_leak(r1, RED=unset)
    wait_for(at_r2(r2, RED_RD, NET3, present=False), "export-to-vpn unset at r2")

    commit_leak(r1, RED=export())
    wait_for(at_r2(r2, RED_RD, NET3, rt=101, labels=[101]), "RED's export again")


def red_has_r2s(r1, r3, present=True):
    "A check: RED's table, zebra's red and r3 have r2's route to RED, or none."
    checks = (
        has_route(r1, R2_RED[1], present, vrf="red"),
        in_rib(r1, R2_RED[1], "red", present),
        has_route(r3, R2_RED[1], present),
    )

    def check():
        for one in checks:
            result = one()
            if result:
                return result
        return None

    return check


def test_import_on_off_unset(tgen):
    """import-from-vpn true (with mpls-forwarding on r1-eth0): r2's route in
    RED, zebra's red and at r3; false and unset: nowhere."""
    r1, _, r3, _ = routers(tgen)
    mpls_forwarding(r1, True)
    commit_leak(r1, RED=export(**imports(100)))
    wait_for(red_has_r2s(r1, r3), "RED's import")
    wait_for(state_has(r1, "red", "import vpn"), "the import in bgpd")

    commit_leak(r1, RED=export(**imports(100, **{"import-from-vpn": False})))
    wait_for(has_route(r1, R2_RED[1], False, vrf="red"), "import-from-vpn false in RED")
    wait_for(has_route(r3, R2_RED[1], False), "import-from-vpn false at r3")

    unset = export(**imports(100))
    del unset["import-from-vpn"]
    commit_leak(r1, RED=unset)
    wait_for(has_route(r1, R2_RED[1], False, vrf="red"), "import unset in RED")

    commit_leak(r1, RED=export(**imports(100)))
    wait_for(red_has_r2s(r1, r3), "RED's import again")


def test_mpls_forwarding_on_off_unset(tgen):
    """mpls-forwarding of r1-eth0, the interface of r2's next hop: on, the
    import from the eBGP peer is valid and reaches zebra and r3; off and
    unset (no entry), it does not; on again, it does."""
    r1, _, r3, _ = routers(tgen)
    mpls_forwarding(r1, False)
    wait_for(in_rib(r1, R2_RED[1], "red", False), "mpls-forwarding false in zebra")
    wait_for(has_route(r3, R2_RED[1], False), "mpls-forwarding false at r3")
    mpls_forwarding(r1, True)
    wait_for(red_has_r2s(r1, r3), "mpls-forwarding true")
    mpls_forwarding(r1, None)
    wait_for(in_rib(r1, R2_RED[1], "red", False), "mpls-forwarding unset in zebra")
    wait_for(has_route(r3, R2_RED[1], False), "mpls-forwarding unset at r3")
    mpls_forwarding(r1, True)
    wait_for(red_has_r2s(r1, r3), "mpls-forwarding true again")


def test_label_changed_one_update(tgen):
    "label 101 to 201 in one commit: r2 receives NET3 once, no withdrawal."
    r1, r2, _, _ = routers(tgen)
    barrier(r1, r2)
    at = log_length(r2)
    commit_leak(r1, RED=export(label=201, **imports(100)))
    wait_for(at_r2(r2, RED_RD, NET3, rt=101, labels=[201]), "label 201 at r2")
    barrier(r1, r2)
    counted(r2, at, RED_RD, NET3, (1, 0))


def test_rd_changed_once(tgen):
    """RD 65001:1 to 65001:7: one withdrawal of the old RD, one announcement
    of the new; then RD, route target and label in one commit back to
    65001:1, 65001:102 and 101: the same counts."""
    r1, r2, _, _ = routers(tgen)
    barrier(r1, r2)
    at = log_length(r2)
    commit_leak(r1, RED=export(7, label=201, **imports(100)))
    wait_for(at_r2(r2, "65001:7", NET3, rt=101, labels=[201]), "RD 65001:7 at r2")
    wait_for(at_r2(r2, RED_RD, NET3, present=False), "RD 65001:1 gone at r2")
    barrier(r1, r2)
    counted(r2, at, RED_RD, NET3, (0, 1))
    counted(r2, at, "65001:7", NET3, (1, 0))

    at = log_length(r2)
    commit_leak(r1, RED=export(1, 102, 101, **imports(100)))
    wait_for(at_r2(r2, RED_RD, NET3, rt=102, labels=[101]), "the three changed at r2")
    wait_for(at_r2(r2, "65001:7", NET3, present=False), "RD 65001:7 gone at r2")
    barrier(r1, r2)
    counted(r2, at, "65001:7", NET3, (0, 1))
    counted(r2, at, RED_RD, NET3, (1, 0))
    commit_leak(r1, RED=export(**imports(100)))
    wait_for(at_r2(r2, RED_RD, NET3, rt=101, labels=[101]), "RED back to 65001:101")


def r1_next_hop(r1):
    paths = vpn_paths(r1, RED_RD, NET3)
    if not paths or len(paths) != 1:
        return None
    return paths[0].get("nexthops", [{}])[0].get("ip")


def test_export_next_hop(tgen):
    """export-next-hop set: RED's route in r1's VPN table has it; unset: it
    has another, and r2 has the route throughout."""
    r1, r2, _, _ = routers(tgen)
    commit_leak(r1, RED=export(**imports(100, **{"export-next-hop": "10.0.12.99"})))

    def has_it():
        got = r1_next_hop(r1)
        return None if got == "10.0.12.99" else "r1's VPN path has next hop %s" % got

    wait_for(has_it, "export-next-hop in r1's VPN table")
    wait_for(state_has(r1, "red", "nexthop vpn export 10.0.12.99"), "next hop in bgpd")
    commit_leak(r1, RED=export(**imports(100)))

    def lost_it():
        got = r1_next_hop(r1)
        return None if got not in (None, "10.0.12.99") else "next hop %s" % got

    wait_for(lost_it, "export-next-hop unset in r1's VPN table")
    wait_for(at_r2(r2, RED_RD, NET3, rt=101, labels=[101]), "RED at r2")


def zebra_labels(r1, vrf=None, gateway=None):
    """The in-labels of zebra's BGP forwarding entries at r1 whose next hop
    is the VRF device vrf (a per-VRF label), or the gateway (a per-next-hop
    label); None where zebra did not answer."""
    out = r1.vtysh_json("show mpls table json")
    if out is None:
        return None
    found = []
    for entry in out.values():
        for nexthop in entry.get("nexthops", []):
            if nexthop.get("type", "").lower() != "bgp":
                continue
            if (
                vrf is not None
                and nexthop.get("interface") == vrf
                and not nexthop.get("nexthop")
            ):
                found.append(entry.get("inLabel"))
            if gateway is not None and nexthop.get("nexthop") == gateway:
                found.append(entry.get("inLabel"))
    return found


def forwarding(r1, r2, per_vrf):
    """A check: RED's route at r2 has one label of the pool, and zebra
    forwards it, by the VRF label of red (per_vrf) or by the per-next-hop
    label of r3's address, and has no other label of red's: a switch of
    the allocation mode that kept the old per-VRF label shows two."""

    def check():
        paths = vpn_paths(r2, RED_RD, NET3)
        if not paths or len(paths) != 1:
            return "r2 has %s of RED's route" % paths
        got = paths[0].get("remoteLabels") or []
        if len(got) != 1 or not in_pool(got[0]):
            return "r2: RED's route has the labels %s" % got
        vrf_labels = zebra_labels(r1, vrf="red")
        nh_labels = zebra_labels(r1, gateway=R3)
        if vrf_labels is None or nh_labels is None:
            return "zebra did not answer"
        want_vrf, want_nh = ([got[0]], []) if per_vrf else ([], [got[0]])
        if vrf_labels != want_vrf:
            return "zebra has the VRF labels %s of red, not %s" % (vrf_labels, want_vrf)
        if nh_labels != want_nh:
            return "zebra has the next-hop labels %s, not %s" % (nh_labels, want_nh)
        return None

    return check


def test_label_auto_per_vrf_and_per_next_hop_refused(tgen):
    """export-label auto: a label of the pool at r2 and zebra's per-VRF
    entry for it; export-label-allocation per-vrf written: the same;
    per-next-hop: refused as not built, the label and zebra's entries as
    they were; back to the manual label and the allocation unset."""
    r1, r2, _, _ = routers(tgen)
    commit_leak(r1, RED=export(label="auto", **imports(100)))
    wait_for(at_r2(r2, RED_RD, NET3, rt=101, labels="pool"), "label auto at r2")
    wait_for(state_has(r1, "red", "label vpn export auto"), "label auto in bgpd")
    wait_for(forwarding(r1, r2, True), "the per-VRF label in zebra")
    per_vrf = imports(100, **{"export-label-allocation": "per-vrf"})
    commit_leak(r1, RED=export(label="auto", **per_vrf))
    wait_for(at_r2(r2, RED_RD, NET3, rt=101, labels="pool"), "per-vrf at r2")
    wait_for(forwarding(r1, r2, True), "per-vrf written in zebra")
    per_nh = imports(100, **{"export-label-allocation": "per-next-hop"})
    red_v4 = tenant_path("RED") + "/address-family/ipv4-unicast/vpn-leaking"

    def unchanged():
        assert (
            state_has(
                r1, "red", "label vpn export allocation-mode per-nexthop", False
            )()
            is None
        )
        assert forwarding(r1, r2, True)() is None

    refused_commit(
        r1,
        SERVICES,
        {"RED": export(label="auto", **per_nh)},
        red_v4 + "/export-label-allocation: " + NOT_BUILT,
        unchanged,
    )
    commit_leak(r1, RED=export(**imports(100)))
    wait_for(at_r2(r2, RED_RD, NET3, rt=101, labels=[101]), "label 101 again")


def r1_holds(r1, route, present=True):
    "A check: r1's VPN table holds r2's route (RD, prefix), or does not."

    def check():
        paths = vpn_paths(r1, *route)
        # no answer is no absence
        if paths is None:
            return "r1 did not answer"
        if bool(paths) == present:
            return None
        return "r1's VPN table %s %s %s" % ("lacks" if present else "holds", *route)

    return check


def refreshes_to_r2(r1):
    "The ROUTE-REFRESH messages r1 sent r2, None where bgpd did not show r2."
    out = r1.vtysh_json("show bgp neighbors %s json" % R2)
    if out is None or R2 not in out:
        return None
    return out[R2].get("messageStats", {}).get("routeRefreshSent", 0)


def test_retain_unset_false_true(tgen):
    """retain-all-vpn-routes unset: r1 holds r2's route nobody imports;
    false: pruned, RED's import stays; unset: back (a refresh); true
    written: kept.
    False asks r2 for nothing (no ROUTE-REFRESH up to a
    barrier), so the route went by the prune alone; r1 keeps no routes of
    r2 inbound, so nothing else could take it away. The topology has no
    VPN peer downstream of r1 (r2 drops its own routes on the AS path):
    the downstream observer is in bgp_vpn_leaking/test_bgp_vpn_leaking.py."""
    r1, r2, r3, _ = routers(tgen)
    wait_for(r1_holds(r1, R2_NONE), "retain unset")
    # no peer is asked, the prune alone removes the route
    refreshes = refreshes_to_r2(r1)
    assert refreshes is not None, "r1 did not show its neighbor r2"
    retain(r1, False)
    wait_for(r1_holds(r1, R2_NONE, False), "retain false pruned nothing")
    barrier(r1, r2)
    assert refreshes_to_r2(r1) == refreshes, "retain false asked r2 again"
    wait_for(state_has(r1, BASE, "no bgp retain route-target all"), "retain in bgpd")
    wait_for(r1_holds(r1, R2_RED), "retain false took RED's import")
    wait_for(red_has_r2s(r1, r3), "RED's import without retain")
    retain(r1, None)
    wait_for(r1_holds(r1, R2_NONE), "retain unset again")
    retain(r1, True)
    wait_for(r1_holds(r1, R2_NONE), "retain true")


def test_imports_in_one_commit_without_retain(tgen):
    """Without retain-all, RED's and BLUE's imports go: r2's routes are
    pruned; both imports added in one commit: both come back to r1, RED,
    BLUE and the CEs."""
    r1, _, r3, r4 = routers(tgen)
    retain(r1, False)
    commit_leak(r1, RED=export(), BLUE=export(2, BARRIER[0], 102))
    wait_for(r1_holds(r1, R2_RED, False), "RED's route pruned")
    wait_for(r1_holds(r1, R2_BLUE, False), "BLUE's route pruned")
    commit_leak(
        r1, RED=export(**imports(100)), BLUE=export(2, BARRIER[0], 102, **imports(200))
    )
    wait_for(r1_holds(r1, R2_RED), "RED's route back")
    wait_for(r1_holds(r1, R2_BLUE), "BLUE's route back")
    wait_for(red_has_r2s(r1, r3), "RED's import back")
    wait_for(has_route(r4, R2_BLUE[1]), "r4 lacks BLUE's import")
    retain(r1, None)


def label_wait(r1):
    out = r1.vtysh_json("show bgp vrf red ipv4 unicast route-leak json")
    return (out or {}).get("labelExport", {}).get("exportWaitingFor")


def test_zebra_away_label_auto(tgen):
    """RED's export off; zebra stopped; RED exports with label auto: the
    route-leak show waits for a label, r1's VPN table has no RED route, so
    r2 has none; zebra back: NET3 at r2 without a commit.

    No barrier here: while zebra is away every manual label has lost its
    registration (bgp_vpn_label_zebra_lost()), so BLUE's export cannot be
    published again either. r1's VPN table is what r1 sends from."""
    r1, r2, _, _ = routers(tgen)
    commit_leak(r1, RED=export(**imports(100, **{"export-to-vpn": False})))
    wait_for(at_r2(r2, RED_RD, NET3, present=False), "RED's export off")
    r1.net.killRouterDaemons(["zebra"])
    commit_leak(r1, RED=export(label="auto", **imports(100)))

    def waits():
        got = label_wait(r1)
        return None if got in ("label", "labelRegistration") else "waits for %s" % got

    wait_for(waits, "RED's export does not wait for its label")
    assert vpn_paths(r1, RED_RD, NET3) == [], "NET3 in r1's VPN table without a label"
    assert (
        at_r2(r2, RED_RD, NET3, present=False)() is None
    ), "NET3 at r2 without a label"
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "r1: starting zebra: %s" % error
    wait_for(at_r2(r2, RED_RD, NET3, rt=101, labels="pool"), "zebra back", count=90)
    commit_leak(r1, RED=export(**imports(100)))
    wait_for(at_r2(r2, RED_RD, NET3, rt=101, labels=[101]), "label 101 again")


def refusal_cases():
    "The merge data below SERVICES or TOP, its root, the text, an id."
    red_v4 = tenant_path("RED") + "/address-family/ipv4-unicast/vpn-leaking"
    no_rd = export()
    del no_rd["export-route-distinguisher"]
    return [
        (SERVICES, {"BLUE": export(1, 102, 102)}, SHARED_RD, "r2-shared-rd"),
        (SERVICES, {"BLUE": export(2, 102, 101)}, SHARED_LABEL, "r11-shared-label"),
        (
            TOP,
            {
                MODULE: {
                    "view": [
                        {
                            "name": "v1",
                            "autonomous-system": 65010,
                            "address-family": {
                                "ipv4-unicast": {"vpn-leaking": {"export-to-vpn": True}}
                            },
                        }
                    ]
                }
            },
            "view v1: /frr-bgp:bgp/view[name='v1']/address-family/ipv4-unicast/"
            "vpn-leaking/export-to-vpn: " + NOT_OF_FAMILY,
            "r7-view",
        ),
        (SERVICES, {"RED": no_rd}, red_v4 + ": " + NO_RD, "r3-export-without-rd"),
    ]


CASES = refusal_cases()


def refused_commit(r1, root, data, message, unchanged=None):
    "One case of CASES: a tenant change replaces the services whole."
    if root == SERVICES:
        saved = {name: dict(vpn) for name, vpn in LEAK.items()}
        for name, vpn in data.items():
            LEAK[name] = vpn
        tree = services()
        LEAK.clear()
        LEAK.update(saved)
        edit_refused(
            r1,
            "replace",
            SERVICES,
            keeping_default(r1, tree),
            message,
            SERVICES,
            unchanged,
        )
    else:
        edit_refused(r1, "merge", TOP, data, message, TOP, unchanged)


@pytest.mark.parametrize(
    "root,data,message", [c[:3] for c in CASES], ids=[c[3] for c in CASES]
)
def test_refused_with_bgpd(tgen, root, data, message):
    r1, r2, _, _ = routers(tgen)
    refused_commit(
        r1,
        root,
        data,
        message,
        asserting(
            at_r2(r2, RED_RD, NET3, rt=101, labels=[101]), "the refusal touched RED"
        ),
    )


# the sessions of r1's peers before bgpd stops, for its start
BEFORE_STOP = {}


def peers_of(r2, r3, r4):
    return ((r2, R1), (r3, "10.0.3.1"), (r4, "10.0.4.1"))


def test_bgpd_stops(tgen):
    r1, r2, r3, r4 = routers(tgen)
    BEFORE_STOP.update(sessions_before(peers_of(r2, r3, r4)))
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")


@pytest.mark.parametrize(
    "root,data,message", [c[:3] for c in CASES], ids=[c[3] for c in CASES]
)
def test_refused_while_bgpd_is_away(tgen, root, data, message):
    r1, _, _, _ = routers(tgen)
    refused_commit(r1, root, data, message)


def leaking_as_before(r1, r2, r3, r4):
    """A check: the leaking of the tree as the tests left it, at r2, RED, BLUE
    and the CEs, and none of r2's routes where the tree imports
    none: the base, zebra's default VRF, the other tenant and its CE."""
    checks = (
        at_r2(r2, RED_RD, NET3, rt=101, labels=[101]),
        at_r2(r2, BLUE_RD, NET4, rt=BARRIER[0], labels=[102]),
        red_has_r2s(r1, r3),
        has_route(r4, R2_BLUE[1]),
        # what must not be there as well
        has_route(r1, R2_RED[1], False),
        has_route(r1, R2_BLUE[1], False),
        in_rib(r1, R2_RED[1], "default", False),
        has_route(r1, R2_BLUE[1], False, vrf="red"),
        has_route(r1, R2_NONE[1], False, vrf="red"),
        has_route(r1, R2_RED[1], False, vrf="blue"),
        has_route(r3, R2_BLUE[1], False),
        has_route(r4, R2_RED[1], False),
    )

    def check():
        for one in checks:
            result = one()
            if result:
                return result
        return None

    return check


def test_bgpd_takes_the_leaking_at_its_start(tgen):
    "bgpd started again: the leaking as before, from mgmtd's running."
    r1, r2, r3, r4 = routers(tgen)
    assert BEFORE_STOP, "no sessions noted before bgpd stopped"
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_sessions_back(peers_of(r2, r3, r4), BEFORE_STOP)
    wait_for(leaking_as_before(r1, r2, r3, r4), "the leaking after bgpd's start", 90)


def test_cold_start(tgen):
    """write memory and a restart of r1's daemons: r2's VPN table, RED's
    import and the CEs are those of the live edits."""
    r1, r2, r3, r4 = routers(tgen)
    peers = peers_of(r2, r3, r4)
    wait_for(leaking_as_before(r1, r2, r3, r4), "the leaking before the cold start")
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
        wait_for(
            leaking_as_before(r1, r2, r3, r4), "the leaking after a cold start", 90
        )
    finally:
        with open(os.path.join(CWD, TOPOLOGY, "r1", "frr.conf")) as conf:
            write_file(r1, "/etc/frr/frr.conf", conf.read())


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
