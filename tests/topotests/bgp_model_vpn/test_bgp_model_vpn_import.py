#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A bgpd --model
applies vpn-leaking/import-from-instance (classic `import vrf NAME`) from
the tree, between tenants and between the base instance and a tenant in
both directions, through the setters of `import vrf` and the leak hold,
inside the one apply of a commit.

Topology leak/ (as test_bgp_model_vpn_leaking.py): r1 runs bgpd --model,
base instance AS 65001 with r2 (PE, AS 65002, eBGP) as its IPv4
and IPv6 VPN neighbor on r1-eth0. The tenants RED (VRF red, r1-eth1, CE r3
with NET3) and BLUE (VRF blue, r1-eth2, CE r4 with NET4) have no AS of
their own. GREEN (VRF green, a dummy green0 with NET7) exports to the VPN
table: its route at r2 is the barrier of the counts.

Each promise is read where it shows: RED's and BLUE's tables, zebra's VRF
RIBs, the CEs, r1's VPN table (RD, route target), r2's VPN table (the
leaked routes stay in r1: none of them at r2), r2's log of the VPN NLRIs it
received, bgpd's state text (`import vrf NAME`).

- RED imports BLUE (BLUE writes its RD): r3 has NET4, r2 none; BLUE has
  nothing of RED. BLUE's export route target written, then unset (the
  RD's value): RED has NET4 after each commit (the importer follows its
  source, not a copy of its route targets; the final state is read, a
  withdrawal and reinstall between two reads is not seen); BLUE's RD
  changed: the same.
  The import removed: NET4 gone from RED, zebra's red and r3.
- The base instance imports RED and RED imports the base instance: NET3 in
  the base table and zebra's default VRF, the base network in RED and at
  r3; both removed.
- RED from VPN export to a source of BLUE in one commit: r2 gets one
  withdrawal of RED's route and no announcement; back in one commit: one
  announcement, no withdrawal.
- BLUE and RED made in one commit with the import; BLUE and the import
  removed in one commit.
- zebra away, the import committed, zebra back: zebra's red and r3 have
  NET4 without another commit.
- Refusals with bgpd running and stopped: an import of itself, of an
  vrf entry without BGP; an importer that exports to the VPN table, a source
  with a label; a source without an RD; an import in a view.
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
from lib import static_model
from lib.bgp_restart_peers import sessions_before, wait_sessions_back
from lib.mgmt_edit import (
    config_loads_ok,
    edit_ok,
    edit_refused,
    edits_ok,
    edits_refused,
    type_edits,
)
from lib.topogen import Topogen
from tenant_lib import (
    ORIGINS,
    origin_vrfs,
    BASE,
    BGP,
    TOP,
    replacing,
    backend,
    blocks,
    established,
    instance_is,
    tenant_path,
    wait_for,
    write_file,
)
from tenant_neighbor_lib import has_route, in_rib, log_length, log_since

VRF = "/frr-vrf:vrf"

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "leak"
MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R2 = "10.0.12.2"
R3 = "10.0.3.3"
R4 = "10.0.4.4"
NET3 = "203.0.113.3/32"
NET4 = "203.0.113.4/32"
NET7 = "10.10.7.0/24"
# the base instance's own network (r1-eth0's connected prefix)
NET_BASE = "10.0.12.0/24"
NET_BASE_HALF = "10.0.12.0/25"
# r2's network in IPv4 unicast, and its VPN route with BLUE's route target
NET_R2 = "10.2.50.0/24"
R2_BLUE = "10.2.4.0/24"
# an address of r1-eth0 whose subnet holds r2's address, more specific
R1_EXTRA = "10.0.12.6/29"
NET_EXTRA = "10.0.12.0/29"
RED_RD = "65001:1"
BLUE_RD = "65001:2"
GREEN_RD = "65001:7"
BASE_RD = "65001:10"

# the texts of bgpd/bgp_model.h
NOT_OF_FAMILY = (
    "bgpd has no such setting in this address family of this instance, "
    "remove it from the configuration"
)
IMPORT_SELF = "an instance does not import from itself"
IMPORT_NO_BGP = "the vrf it names has no BGP: an instance imports from a vrf with BGP"
IMPORTER_LEAKS = (
    "the family imports from instances (import-from-instance), which excludes "
    "leaking with the VPN table in it"
)
SOURCE_LEAKS = (
    "another instance imports this family (import-from-instance), which excludes "
    "leaking with the VPN table in it: only its RD and export route targets are "
    "written"
)
SOURCE_NO_RD = (
    "another instance imports this family (import-from-instance), which needs the "
    "RD of its routes: write export-route-distinguisher"
)

# the name, VRF, router-id, CE and CE's AS of RED and BLUE
CE_TENANTS = {
    "RED": ("red", "10.0.3.1", R3, 65003),
    "BLUE": ("blue", "10.0.4.1", R4, 65004),
}

# the tree as the tests have it now: the vpn-leaking of IPv4 unicast of
# each tenant with BGP (None: the vrf entry has no BGP, absent: no vrf entry), and
# of the base instance
LEAK = {"RED": {}, "BLUE": {}}
BASE_LEAK = {}
# the networks of the base instance, and more of its leaves
BASE_NETWORKS = [NET_BASE]
BASE_MORE = {}
# the route target of GREEN's export, one more at each barrier
BARRIER = [300]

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


def source(number, **more):
    "The vpn-leaking of a source: its RD 65001:number."
    out = {"export-route-distinguisher": rd(number)}
    out.update(more)
    return out


def importing(*keys, **more):
    "The vpn-leaking of an importer of the instances keys (vrf entry names)."
    out = {"import-from-instance": [{"instance": key} for key in keys]}
    out.update(more)
    return out


def export(number, rt, label):
    "An export to the VPN table with the RD 65001:number, its route target and label."
    return {
        "export-to-vpn": True,
        "export-route-distinguisher": rd(number),
        "export-route-target": rts(rt),
        "export-label": label,
    }


def green():
    "GREEN: NET7 from green0, exported to the VPN table (the barrier)."
    return {
        "name": "GREEN",
        "linux-vrf": "green",
        "frr-bgp:bgp": {
            "router-id": "10.10.7.1",
            "address-family": {
                "ipv4-unicast": {
                    "redistribute": [{"protocol": "connected"}],
                    "vpn-leaking": export(7, BARRIER[0], 107),
                }
            },
        },
    }


def services():
    """vrf default with the base instance (base_tree()) first, the tenants
    as LEAK has them, GREEN last."""
    entries = [{"name": "default", MODULE: base_tree()[MODULE]}]
    for name, (vrf, rid, ce, asn) in CE_TENANTS.items():
        if name not in LEAK:
            continue
        entry = {"name": name, "linux-vrf": vrf}
        if LEAK[name] is not None:
            bgp = {
                "router-id": rid,
                "ebgp-requires-policy": False,
                "neighbor-defaults": {"timers": {"connect-retry": 1}},
                "neighbor": [{"address": ce, "remote-as": asn}],
            }
            if LEAK[name]:
                bgp["address-family"] = {"ipv4-unicast": {"vpn-leaking": LEAK[name]}}
            entry["frr-bgp:bgp"] = bgp
        entries.append(entry)
    entries.append(green())
    return {"frr-vrf:vrf": entries}


def base_tree():
    "The base instance with its network and BASE_LEAK."
    tree = dict(INSTANCE)
    tree.update(BASE_MORE)
    unicast = {"network": [{"prefix": prefix} for prefix in BASE_NETWORKS]}
    if BASE_LEAK:
        unicast["vpn-leaking"] = dict(BASE_LEAK)
    tree["address-family"] = {"ipv4-unicast": unicast}
    return {MODULE: tree}


def commit(r1, **leaks):
    """The vpn-leaking of the tenants named (a dict, None: no BGP, "gone":
    no vrf entry) in one commit with the others as they are: the services
    replaced whole."""
    for name, vpn in leaks.items():
        if vpn == "gone":
            LEAK.pop(name, None)
        else:
            LEAK[name] = dict(vpn) if vpn is not None else None
    edits_ok(r1, replacing(r1, services()))


def commit_base(r1, vpn):
    "The vpn-leaking of the base instance (a dict, {} for none), the instance replaced."
    BASE_LEAK.clear()
    BASE_LEAK.update(vpn)
    edits_ok(r1, [("replace", BGP, base_tree())] + type_edits("default", base_tree()))


def commit_both(r1, vpn, **leaks):
    """The base instance's vpn-leaking (vpn) and the tenants' (leaks, as
    commit()) in one commit (each alone would leave a source without its
    RD or an importer with one): the services replaced whole, vrf entry
    default in them."""
    BASE_LEAK.clear()
    BASE_LEAK.update(vpn)
    for name, one in leaks.items():
        LEAK[name] = dict(one)
    edits_ok(r1, replacing(r1, services()))


@pytest.fixture(scope="module")
def tgen(request):
    """r1 with bgpd --model, r2, r3 and r4 with bgpd --model, from leak/.
    The VRFs of r1 are made after the start (a start flushes the addresses
    the test gives)."""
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
    for cmd in (
        "ip link add green type vrf table 30",
        "ip link set green up",
        "ip link add green0 type dummy",
        "ip link set green0 master green",
        "ip link set green0 up",
        "ip addr replace 10.10.7.1/24 dev green0",
    ):
        r1.cmd_raises(cmd)
    yield tgen
    tgen.stop_topology()


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tuple(tgen.gears[name] for name in ("r1", "r2", "r3", "r4"))


def vpn_paths(router, rd_text, prefix):
    """The paths of prefix under the RD rd_text in router's IPv4 VPN table
    ([] for none), None where bgpd gave no JSON answer (it is not running)."""
    out = router.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (rd_text, prefix))
    if out is None:
        return None
    return out.get(rd_text, {}).get("paths", [])


def vpn_has(router, rd_text, prefix, rt=None, present=True):
    """A check: router's VPN table has prefix under rd_text (with the route
    target 65001:rt on each path where given), or has none. An answer that
    is no JSON (bgpd not running) fails both: it shows no absence."""

    def check():
        paths = vpn_paths(router, rd_text, prefix)
        if paths is None:
            return "%s: no JSON answer about %s %s" % (router.name, rd_text, prefix)
        if not present:
            return (
                None if not paths else "%s has %s %s" % (router.name, rd_text, prefix)
            )
        if not paths:
            return "%s lacks %s %s" % (router.name, rd_text, prefix)
        for path in paths:
            got = path.get("extendedCommunity", {}).get("string", "")
            if rt is not None and got != "RT:65001:%d" % rt:
                return "%s: %s %s carries %r" % (router.name, rd_text, prefix, got)
        return None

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


def state_has(router, vrf, line, present=True):
    """A check: bgpd's state of the instance of vrf (BASE: the base
    instance) has line, or has it not."""
    key = BASE if vrf == BASE else "vrf %s" % vrf

    def check():
        if (line in blocks(router).get(key, [])) == present:
            return None
        return "%s: bgpd's state of %r %s %r" % (
            router.name,
            vrf,
            "lacks" if present else "has",
            line,
        )

    return check


def red_has_blue(r1, r3, present=True):
    "A check: RED's table, zebra's red and r3 have NET4 (r4's route), or none."
    return all_of(
        has_route(r1, NET4, present, vrf="red"),
        in_rib(r1, NET4, "red", present),
        has_route(r3, NET4, present),
    )


def barrier(r1, r2):
    """Everything r1 sent r2 before this is at r2: GREEN's export gets a new
    route target, and r2 has it (one session, in order)."""
    BARRIER[0] += 1
    edits_ok(r1, replacing(r1, services()))
    wait_for(vpn_has(r2, GREEN_RD, NET7, rt=BARRIER[0]), "the barrier did not reach r2")


def nlri_counts(r2, at, rd_text, prefix):
    """The announcements and withdrawals of prefix under rd_text that r2
    logged since the length at of its log (as test_bgp_model_vpn_leaking.py)."""
    key = "RD %s %s " % (rd_text, prefix)
    lines = log_since(r2, at)
    announced = sum(1 for line in lines if ("rcvd " + key) in line)
    withdrawn = sum(
        1
        for line in lines
        if ("rcvd UPDATE about " + key) in line and "-- withdrawn" in line
    )
    return announced, withdrawn


def counted(r2, at, rd_text, prefix, want):
    got = nlri_counts(r2, at, rd_text, prefix)
    assert got == want, "r2 received %s %s %s times (announced, withdrawn), not %s" % (
        rd_text,
        prefix,
        got,
        want,
    )


def asserting(check, what):
    """check (None when it holds) as a callback of edit_refused(), which
    asserts by itself."""

    def run():
        result = check()
        assert result is None, "%s: %s" % (what, result)

    return run


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_instances_come_up(tgen):
    r1, r2, r3, r4 = routers(tgen)
    commit_base(r1, {})
    commit(r1)
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(established(r3, "10.0.3.1"), "r3 never reached RED", count=90)
    wait_for(established(r4, "10.0.4.1"), "r4 never reached BLUE", count=90)
    wait_for(has_route(r1, NET3, vrf="red"), "RED lacks r3's route")
    wait_for(has_route(r1, NET4, vrf="blue"), "BLUE lacks r4's route")
    wait_for(has_route(r1, NET_BASE), "the base lacks its network")
    wait_for(vpn_has(r2, GREEN_RD, NET7, rt=BARRIER[0]), "GREEN at r2")


def test_red_imports_blue(tgen):
    """RED imports BLUE: RED, zebra's red and r3 have NET4; r1's VPN table
    holds it under BLUE's RD with the RD's value as route target; r2 has
    none; BLUE has nothing of RED."""
    r1, r2, r3, _ = routers(tgen)
    commit(r1, RED=importing("BLUE"), BLUE=source(2))
    wait_for(red_has_blue(r1, r3), "RED's import of BLUE")
    wait_for(state_has(r1, "red", "import vrf blue"), "the import in bgpd")
    wait_for(vpn_has(r1, BLUE_RD, NET4, rt=2), "BLUE's route in r1's VPN table")
    barrier(r1, r2)
    assert vpn_has(r2, BLUE_RD, NET4, present=False)() is None, "NET4 reached r2"
    assert has_route(r1, NET3, False, vrf="blue")() is None, "BLUE imported RED"


def test_red_has_blue_after_source_route_target_edits(tgen):
    """BLUE's export route target written (65001:222), then unset (the RD's
    value): r1's VPN table carries each, and RED has NET4 after each commit
    (the final state: its import route targets follow its source)."""
    r1, _, r3, _ = routers(tgen)
    commit(r1, BLUE=source(2, **{"export-route-target": rts(222)}))
    wait_for(vpn_has(r1, BLUE_RD, NET4, rt=222), "the written route target")
    wait_for(red_has_blue(r1, r3), "RED with BLUE's route target written")
    commit(r1, BLUE=source(2))
    wait_for(vpn_has(r1, BLUE_RD, NET4, rt=2), "the RD's value again")
    wait_for(red_has_blue(r1, r3), "RED with BLUE's route target unset")


def test_red_has_blue_after_source_rd_edits(tgen):
    """BLUE's RD 65001:2 to 65001:5: NET4 under 65001:5 with its value as
    route target, none under 65001:2, RED has it after the commit (the
    final state); back to 65001:2."""
    r1, _, r3, _ = routers(tgen)
    commit(r1, BLUE=source(5))
    wait_for(vpn_has(r1, "65001:5", NET4, rt=5), "BLUE's new RD")
    wait_for(vpn_has(r1, BLUE_RD, NET4, present=False), "BLUE's old RD")
    wait_for(red_has_blue(r1, r3), "RED after BLUE's RD changed")
    commit(r1, BLUE=source(2))
    wait_for(vpn_has(r1, BLUE_RD, NET4, rt=2), "BLUE's RD back")
    wait_for(red_has_blue(r1, r3), "RED after BLUE's RD came back")


def test_import_removed(tgen):
    "RED's entry removed: NET4 gone from RED, zebra's red, r3 and r1's VPN table."
    r1, _, r3, _ = routers(tgen)
    commit(r1, RED={})
    wait_for(red_has_blue(r1, r3, False), "RED still imports BLUE")
    wait_for(vpn_has(r1, BLUE_RD, NET4, present=False), "BLUE leaks without importer")
    wait_for(state_has(r1, "red", "import vrf blue", False), "the import in bgpd")


def test_base_and_red_import_each_other(tgen):
    """The base instance imports RED, RED imports the base instance: NET3 in
    the base table and zebra's default VRF, the base network in RED and at
    r3, nothing of it at r2; both removed. Each commit holds both, the
    two roots in one: a source needs its RD, a pure importer writes none."""
    r1, r2, r3, _ = routers(tgen)
    commit_both(
        r1, importing("RED", **source(10)), RED=importing("default", **source(1))
    )
    wait_for(has_route(r1, NET3), "the base lacks NET3")
    wait_for(in_rib(r1, NET3, "default"), "zebra's default VRF lacks NET3")
    wait_for(has_route(r1, NET_BASE, vrf="red"), "RED lacks the base network")
    wait_for(has_route(r3, NET_BASE), "r3 lacks the base network")
    wait_for(state_has(r1, BASE, "import vrf red"), "the base's import in bgpd")
    wait_for(state_has(r1, "red", "import vrf default"), "RED's import in bgpd")
    barrier(r1, r2)
    for rd_text, prefix in ((RED_RD, NET3), (BASE_RD, NET_BASE)):
        assert vpn_has(r2, rd_text, prefix, present=False)() is None, (
            "%s at r2" % prefix
        )

    commit_both(r1, {}, RED={})
    wait_for(has_route(r1, NET3, False), "the base keeps NET3")
    wait_for(in_rib(r1, NET3, "default", False), "zebra's default VRF keeps NET3")
    wait_for(has_route(r3, NET_BASE, False), "r3 keeps the base network")
    wait_for(vpn_has(r1, BASE_RD, NET_BASE, present=False), "the base leaks alone")


def r2_unicast(r2, present):
    """r2's IPv4 unicast with r1 and its network NET_R2 (a blackhole route),
    configured or removed."""
    no = "" if present else "no "
    static_model.lines_ok(r2, ["%sip route %s blackhole" % (no, NET_R2)])
    if present:
        edit_ok(
            r2,
            "merge",
            BGP,
            {
                "frr-bgp:bgp": {
                    "address-family": {
                        "ipv4-unicast": {"network": [{"prefix": NET_R2}]}
                    },
                    "neighbor": [
                        {
                            "address": R1,
                            "address-family": {
                                "ipv4-unicast": {"admin-state": "enable"}
                            },
                        }
                    ],
                }
            },
        )
    else:
        edits_ok(
            r2,
            [
                (
                    "remove",
                    BGP + "/address-family/ipv4-unicast/network[prefix='%s']" % NET_R2,
                    None,
                ),
                (
                    "remove",
                    BGP
                    + "/neighbor[address='%s']/address-family/ipv4-unicast/admin-state"
                    % R1,
                    None,
                ),
            ],
        )


def path_valid(router, prefix, vrf):
    """A check of prefix's paths in router's BGP table of vrf: the list of
    their valid flags, which the caller compares. None where the show gave
    no JSON or no paths."""
    out = router.vtysh_json("show bgp vrf %s ipv4 unicast %s json" % (vrf, prefix))
    if not out or not out.get("paths"):
        return None
    return [bool(path.get("valid")) for path in out["paths"]]


def nexthop_resolved_by(router, address, prefix):
    """A check: an entry of router's default next hop cache for address is
    resolved by prefix."""

    def check():
        out = router.vtysh_json("show bgp nexthop json")
        if out is None or "ipv4" not in out:
            return "%s: no next hop cache in %r" % (router.name, out)
        for key, entry in out["ipv4"].items():
            if key.split(" ")[0] != address:
                continue
            if entry.get("resolvedPrefix") == prefix:
                return None
        return "%s: no entry of %s resolved by %s: %s" % (
            router.name,
            address,
            prefix,
            out["ipv4"],
        )

    return check


def test_vpn_import_through_a_next_hop_an_instance_import_shares(tgen):
    """RED imports the base instance, which has r2's unicast route through
    r2's address. BLUE imports r2's VPN route through the same next hop,
    which has IP reachability only (no mpls-forwarding on r1-eth0): the
    VPN route stays invalid in BLUE, at the import and after the next hop
    changes its resolution. RED's route stays valid."""
    r1, r2, _, _ = routers(tgen)
    blue_before = LEAK.get("BLUE")
    neighbor = INSTANCE["neighbor"][0]["address-family"]
    r2_unicast(r2, True)
    neighbor["ipv4-unicast"] = {"admin-state": "enable"}
    try:
        commit_both(r1, source(10), RED=importing("default"))
        wait_for(has_route(r1, NET_R2), "the base lacks r2's unicast route")
        wait_for(
            lambda: None if path_valid(r1, NET_R2, "red") == [True] else "not valid",
            "RED's import of r2's unicast route",
        )
        commit(
            r1,
            BLUE={"import-from-vpn": True, "import-route-target": rts(200)},
        )
        wait_for(has_route(r1, R2_BLUE, vrf="blue"), "BLUE lacks r2's VPN route")
        assert path_valid(r1, R2_BLUE, "blue") == [
            False
        ], "BLUE's VPN route is valid without a labelled path to its next hop"
        assert in_rib(r1, R2_BLUE, "blue", False)() is None

        # r2's next hop must be connected (a single-hop eBGP peer): a
        # connected subnet of r1-eth0 that is more specific resolves it
        r1.cmd_raises("ip addr add %s dev r1-eth0" % R1_EXTRA)
        try:
            wait_for(
                nexthop_resolved_by(r1, R2, NET_EXTRA),
                "r2's next hop not resolved by the more specific subnet",
            )
            assert path_valid(r1, R2_BLUE, "blue") == [
                False
            ], "BLUE's VPN route changed its validity with the next hop"
            assert path_valid(r1, NET_R2, "red") == [True]
        finally:
            r1.cmd_raises("ip addr del %s dev r1-eth0" % R1_EXTRA)
    finally:
        commit(r1, BLUE=blue_before if blue_before is not None else {})
        neighbor["ipv4-unicast"] = {"admin-state": "disable"}
        commit_both(r1, {}, RED={})
        r2_unicast(r2, False)
    wait_for(has_route(r1, NET_R2, False), "the base keeps r2's unicast route")


def unique_object(pairs):
    "A JSON object of pairs, refused where a key comes twice."
    keys = [key for key, _ in pairs]
    dups = sorted({key for key in keys if keys.count(key) > 1})
    assert not dups, "keys more than once: %s" % dups
    return dict(pairs)


def import_check_keys(router):
    """A check: the keys of the IPv4 entries of router's import check table,
    each key once. None where the show gave no JSON."""
    out = router.vtysh_cmd("show bgp import-check-table json")
    try:
        data = json.loads(out, object_pairs_hook=unique_object)
    except ValueError:
        return None
    return sorted(data.get("ipv4", {}))


def test_import_check_prefixes_of_one_address_have_keys_of_their_own(tgen):
    """The base instance checks its networks NET_BASE and a half of it
    against the RIB: the JSON of the import check table has an entry for
    each, under a key of its own (the prefix with its length)."""
    r1 = routers(tgen)[0]
    BASE_NETWORKS.append(NET_BASE_HALF)
    BASE_MORE["network-requires-rib-route"] = True
    try:
        commit_base(r1, dict(BASE_LEAK))
        want = sorted([NET_BASE, NET_BASE_HALF])
        wait_for(
            lambda: (
                None
                if import_check_keys(r1) == want
                else "keys %s" % import_check_keys(r1)
            ),
            "the import check table",
        )
    finally:
        BASE_NETWORKS.remove(NET_BASE_HALF)
        BASE_MORE.clear()
        commit_base(r1, dict(BASE_LEAK))


def test_export_to_source_in_one_commit(tgen):
    """RED exports to the VPN table; one commit makes it a source of BLUE
    instead (its export, label and route target gone, its RD kept): r2
    receives one withdrawal and no announcement of RED's route, BLUE and r4
    have NET3. Back in one commit: one announcement, no withdrawal, BLUE
    has NET3 no more. The session to r2 and its capabilities are fixed."""
    r1, r2, _, r4 = routers(tgen)
    commit(r1, RED=export(1, 101, 101))
    wait_for(vpn_has(r2, RED_RD, NET3, rt=101), "RED's export at r2")
    barrier(r1, r2)
    at = log_length(r2)
    commit(r1, RED=source(1), BLUE=importing("RED"))
    wait_for(vpn_has(r2, RED_RD, NET3, present=False), "RED's export gone at r2")
    wait_for(has_route(r1, NET3, vrf="blue"), "BLUE lacks NET3")
    wait_for(has_route(r4, NET3), "r4 lacks NET3")
    barrier(r1, r2)
    counted(r2, at, RED_RD, NET3, (0, 1))

    at = log_length(r2)
    commit(r1, RED=export(1, 101, 101), BLUE={})
    wait_for(vpn_has(r2, RED_RD, NET3, rt=101), "RED's export back at r2")
    wait_for(has_route(r1, NET3, False, vrf="blue"), "BLUE keeps NET3")
    wait_for(has_route(r4, NET3, False), "r4 keeps NET3")
    barrier(r1, r2)
    counted(r2, at, RED_RD, NET3, (1, 0))
    commit(r1, RED={})
    wait_for(vpn_has(r2, RED_RD, NET3, present=False), "RED's export off")


def test_made_in_one_commit(tgen):
    """RED and BLUE without BGP, then made again in one commit with RED's
    import of BLUE: RED, zebra's red and r3 have NET4."""
    r1, _, r3, r4 = routers(tgen)
    commit(r1, RED=None, BLUE=None)
    wait_for(instance_is(r1, "red", None), "RED's BGP did not end")
    wait_for(instance_is(r1, "blue", None), "BLUE's BGP did not end")
    commit(r1, RED=importing("BLUE"), BLUE=source(2))
    wait_for(established(r3, "10.0.3.1"), "r3 never reached RED again", count=90)
    wait_for(established(r4, "10.0.4.1"), "r4 never reached BLUE again", count=90)
    wait_for(red_has_blue(r1, r3), "RED's import of BLUE made in one commit")


def test_removed_in_one_commit(tgen):
    """BLUE's BGP and RED's import of it removed in one commit: NET4 gone
    from RED, zebra's red, r3 and r1's VPN table, RED's own route stays;
    then both back."""
    r1, _, r3, r4 = routers(tgen)
    commit(r1, RED={}, BLUE=None)
    wait_for(instance_is(r1, "blue", None), "BLUE's BGP did not end")
    wait_for(red_has_blue(r1, r3, False), "RED kept BLUE's route")
    wait_for(vpn_has(r1, BLUE_RD, NET4, present=False), "BLUE's route in the VPN table")
    wait_for(has_route(r1, NET3, vrf="red"), "RED lost its own route")
    commit(r1, RED=importing("BLUE"), BLUE=source(2))
    wait_for(established(r4, "10.0.4.1"), "r4 never reached BLUE again", count=90)
    wait_for(red_has_blue(r1, r3), "RED's import of BLUE again")


def test_zebra_away_then_back(tgen):
    """RED's import removed; zebra stopped; the import committed; zebra
    started: zebra's red and r3 have NET4 without another commit."""
    r1, _, r3, _ = routers(tgen)
    commit(r1, RED={})
    wait_for(red_has_blue(r1, r3, False), "RED's import removed")
    r1.net.killRouterDaemons(["zebra"])
    commit(r1, RED=importing("BLUE"))
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "r1: starting zebra: %s" % error
    wait_for(red_has_blue(r1, r3), "RED's import after zebra came back", count=90)


def refusal_cases():
    "The tenants' vpn-leaking (or the base's merge data), the text, an id."
    red_v4 = tenant_path("RED") + "/address-family/ipv4-unicast/vpn-leaking"
    blue_v4 = tenant_path("BLUE") + "/address-family/ipv4-unicast/vpn-leaking"
    view = {
        MODULE: {
            "view": [
                {
                    "name": "v1",
                    "autonomous-system": 65010,
                    "address-family": {
                        "ipv4-unicast": {"vpn-leaking": importing("default")}
                    },
                }
            ]
        }
    }
    return [
        (
            {"RED": importing("RED")},
            red_v4 + "/import-from-instance[instance='RED']: " + IMPORT_SELF,
            "r5-itself",
        ),
        (
            {"RED": importing("BLUE"), "BLUE": None},
            red_v4 + "/import-from-instance[instance='BLUE']: " + IMPORT_NO_BGP,
            "r5-no-bgp",
        ),
        (
            {"RED": dict(importing("BLUE"), **export(1, 101, 101))},
            red_v4 + "/export-to-vpn: " + IMPORTER_LEAKS,
            "r6-importer-exports",
        ),
        (
            {"BLUE": source(2, **{"export-label": 102})},
            blue_v4 + "/export-label: " + SOURCE_LEAKS,
            "r6-source-label",
        ),
        ({"BLUE": {}}, blue_v4 + ": " + SOURCE_NO_RD, "d3-source-without-rd"),
        (
            view,
            "view v1: /frr-bgp:bgp/view[name='v1']/address-family/ipv4-unicast/"
            "vpn-leaking/import-from-instance[instance='default']: " + NOT_OF_FAMILY,
            "r7-view",
        ),
    ]


CASES = refusal_cases()


def refused_commit(r1, data, message, unchanged=None):
    "One case of CASES: a tenant change replaces the services whole."
    if MODULE in data:
        edit_refused(r1, "merge", TOP, data, message, TOP, unchanged)
        return
    saved = {name: vpn for name, vpn in LEAK.items()}
    LEAK.update(data)
    tree = services()
    LEAK.clear()
    LEAK.update(saved)
    edits_refused(r1, replacing(r1, tree), message, [VRF], unchanged)


@pytest.mark.parametrize(
    "data,message", [c[:2] for c in CASES], ids=[c[2] for c in CASES]
)
def test_refused_with_bgpd(tgen, data, message):
    r1, _, r3, _ = routers(tgen)
    refused_commit(
        r1,
        data,
        message,
        asserting(red_has_blue(r1, r3), "the refusal touched RED's import"),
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
    "data,message", [c[:2] for c in CASES], ids=[c[2] for c in CASES]
)
def test_refused_while_bgpd_is_away(tgen, data, message):
    r1, _, _, _ = routers(tgen)
    refused_commit(r1, data, message)


def as_before(r1, r2, r3):
    "A check: RED imports BLUE as the tests left it, GREEN at r2."
    return all_of(
        red_has_blue(r1, r3),
        vpn_has(r1, BLUE_RD, NET4, rt=2),
        vpn_has(r2, BLUE_RD, NET4, present=False),
        vpn_has(r2, GREEN_RD, NET7, rt=BARRIER[0]),
        has_route(r1, NET3, False, vrf="blue"),
    )


def test_bgpd_takes_the_import_at_its_start(tgen):
    "bgpd started again: the import as before, from mgmtd's running."
    r1, r2, r3, r4 = routers(tgen)
    assert BEFORE_STOP, "no sessions noted before bgpd stopped"
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_sessions_back(peers_of(r2, r3, r4), BEFORE_STOP)
    wait_for(as_before(r1, r2, r3), "the import after bgpd's start", 90)


def test_cold_start(tgen):
    """write memory and a restart of r1's daemons: the import as the live
    edits left it."""
    r1, r2, r3, r4 = routers(tgen)
    peers = peers_of(r2, r3, r4)
    wait_for(as_before(r1, r2, r3), "the import before the cold start")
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
        wait_for(as_before(r1, r2, r3), "the import after a cold start", 90)
    finally:
        with open(os.path.join(CWD, TOPOLOGY, "r1", "frr.conf")) as conf:
            write_file(r1, "/etc/frr/frr.conf", conf.read())


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
