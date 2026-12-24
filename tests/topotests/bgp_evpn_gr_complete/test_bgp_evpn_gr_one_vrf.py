#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd restarts with graceful restart in one of its instances only.

r1 has r2's rows of three VRFs: vrf default is the EVPN instance and has
the hosts and r2's unicast routes, RED imports r2's network from it, BLUE is
an underlay VRF with a session and routes of its own. One of the three is
a graceful restarter, or was one until bgpd stopped. r2 takes
one row of each kind away while bgpd is stopped.

Whichever VRF it is, r1's kernel has at the end what r2 still has, and nothing
of what it took away: zebra keeps no row that no completion and no timer
ends. The rows of the VRF that is a restarter stay while bgpd is away, with
the EVPN instance also the EVPN state. The rows of the others go: BLUE keeps its
routes for its own graceful restart alone, and RED has a mode of its own. RED's routes forward through a
next hop and its router MAC: where they stay these two do, they go with the last
route that has them.

The last cases have no EVPN.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok, VRF_LIST

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    DEFAULT_BGP,
    RED_BGP,
    RED_GONE,
    RED_KEPT,
    Log,
    Size,
    VNIS,
    expect,
    fdb_macs,
    ip_json,
    mac_of,
    neighbor,
    net_of,
    r2_first_ones,
    session_up,
    settled,
    start,
    start_bgpd,
    tenant_rows,
    topology,
    unicast_rows,
    zebra_record,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SIZE = Size(macs=3, nets=3)
BLUE = "/frr-vrf:vrf[name='BLUE']"
BLUE_BGP = BLUE + "/frr-bgp:bgp"
BLUE_ADDR = {"r1": "192.168.2.1", "r2": "192.168.2.2"}
BLUE_NETS = ["10.50.%d.0/24" % number for number in range(3)]
BGP = {"default": DEFAULT_BGP, "RED": RED_BGP, "BLUE": BLUE_BGP}
# what the restarts leave for the tests after them: {(evpn, where): {...}}
SEEN = {}
# (whether there is EVPN, the VRF that is a restarter)
CASES = [(True, "default"), (True, "RED"), (True, "BLUE")]
CASES += [(False, "default"), (False, "BLUE")]
IDS = ["evpn-default", "evpn-RED", "evpn-BLUE", "ipv4-default", "ipv4-BLUE"]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = topology(request.module.__name__, SIZE)
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        router.cmd_raises("ip link add BLUE type vrf table 20")
        router.cmd_raises("ip link set BLUE up")
        router.cmd_raises("ip link set %s-eth1 master BLUE" % name)
        router.cmd_raises("ip addr add %s/24 dev %s-eth1" % (BLUE_ADDR[name], name))
    yield tgen
    tgen.stop_topology()


def blue(router):
    "The vrf entry BLUE of router with its instance."
    other = BLUE_ADDR["r2" if router.name == "r1" else "r1"]
    bgp = {
        "autonomous-system": 65000,
        "router-id": BLUE_ADDR[router.name],
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
        },
        "neighbor": [{"address": other, "remote-as": 65000}],
    }
    entry = {"name": "BLUE", "type": "underlay", "frr-bgp:bgp": bgp}
    if router.name == "r2":
        # shut down first: enabling it starts the window with the short time
        bgp["admin-state"] = "disable"
        bgp["graceful-restart"] = {"restart-time": 2}
        networks = [{"prefix": net} for net in BLUE_NETS]
        bgp["address-family"] = {"ipv4-unicast": {"network": networks}}
        entry["frr-static:static-routes"] = {
            "route": [{"prefix": net, "blackhole": {}} for net in BLUE_NETS]
        }
    return {VRF_LIST: [entry]}


def restarter_in(r1, where):
    """r1 is a graceful restarter in its instance of the VRF where only, or in none.
    RED says so itself, without a mode it follows vrf default."""
    edits = [("remove", BGP[vrf] + "/graceful-restart/mode", None) for vrf in BGP]
    for vrf, mode in (("RED", "helper"), (where, "restarter")):
        if vrf:
            gr = {"graceful-restart": {"mode": mode}}
            edits.append(("merge", BGP[vrf], {"frr-bgp:bgp": gr}))
    edits_ok(r1, edits)


def records(r1, where):
    "A check: zebra has a graceful restart record of the VRF where only."

    def check():
        got = [vrf for vrf in BGP if zebra_record(r1, vrf) is not None]
        want = [where] if where else []
        return None if got == want else "records of %s, not %s" % (got, want)

    return check


def rows_of(r1):
    "r1's rows of r2 by what they hang on: {name: {row}}."
    macs = set()
    for vni in VNIS:
        macs |= fdb_macs(r1, "vxlan%d" % vni) - {"00:00:00:00:00:00"}
    tenant = tenant_rows(r1)
    blue_rows = ip_json(r1, "ip -j route show vrf BLUE")
    return {
        "hosts": macs,
        "underlay of RED": tenant & {"router MAC", "next hop"},
        "RED": tenant - {"router MAC", "next hop"},
        "default": unicast_rows(r1),
        "BLUE": {row["dst"] for row in blue_rows if row.get("protocol") == "bgp"},
    }


def rows_r2_has(evpn, gone):
    "rows_of() with all that r2 has, and (gone) what it takes away."
    first = 0 if gone else 1
    want = {
        "hosts": {mac_of(vni, n) for vni in VNIS for n in range(first, SIZE.macs)},
        "underlay of RED": {"router MAC", "next hop"},
        "RED": {RED_KEPT} | ({RED_GONE} if gone else set()),
        "default": {net_of(n) for n in range(first, SIZE.nets)},
        "BLUE": set(BLUE_NETS[first:]),
    }
    if not evpn:
        for name in ("hosts", "underlay of RED", "RED"):
            want[name] = set()
    return want


def holds(r1, want):
    "A check: r1's kernel has exactly the rows want of r2."

    def check():
        got = rows_of(r1)
        wrong = {}
        for name, rows in want.items():
            if got[name] != rows:
                wrong[name] = {
                    "missing": sorted(rows - got[name]),
                    "left": sorted(got[name] - rows),
                }
        return None if not wrong else str(wrong)

    return check


def r2_first_blue(r2, on):
    "r2 has the first of its networks in BLUE, or not."
    path = BLUE_BGP + "/address-family/ipv4-unicast"
    if not on:
        edit_ok(r2, "remove", path + "/network[prefix='%s']" % BLUE_NETS[0])
        return
    networks = {"ipv4-unicast": {"network": [{"prefix": BLUE_NETS[0]}]}}
    edit_ok(r2, "merge", BLUE_BGP, {"frr-bgp:bgp": {"address-family": networks}})


def r2_first_of_all(r2, on):
    "r2 has the first row of each kind, or not."
    r2_first_ones(r2, SIZE, on)
    r2_first_blue(r2, on)


def blue_up(r1):
    "A check: r1's session in BLUE is Established."

    def check():
        state = neighbor(r1, BLUE_ADDR["r2"], "BLUE").get("bgpState")
        return None if state == "Established" else "BLUE: %s" % state

    return check


def clean_start(tgen, evpn, where):
    """r1's kernel and zebra have nothing of an earlier restart, r1 is a
    restarter in the VRF where."""
    r1 = tgen.gears["r1"]
    restarter_in(r1, None)
    expect(records(r1, None), "no restarter", count=20)
    # without a record zebra removes all that bgpd sent
    r1.net.killRouterDaemons(["bgpd"])
    nothing = {name: set() for name in rows_of(r1)}
    try:
        expect(holds(r1, nothing), "without bgpd and without a restarter", count=20)
        # an instance without a neighbor makes its record at the start of bgpd
        if where == "RED":
            restarter_in(r1, where)
    finally:
        # frr.conf would bring EVPN back
        start_bgpd(r1, load=evpn)
    restarter_in(r1, where)


def restart(tgen, evpn, where, meanwhile=None):
    """r1, a restarter in the VRF where, stops its bgpd. r2 takes the first row
    of each kind away, meanwhile() runs, bgpd starts again. Returns
    rows_of() after ten seconds without bgpd."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2_first_of_all(r2, True)
    clean_start(tgen, evpn, where)
    expect(session_up(tgen), "the session", count=60)
    expect(blue_up(r1), "BLUE's session", count=60)
    expect(records(r1, where), "before the stop", count=20)
    settled(holds(r1, rows_r2_has(evpn, True)), "before the stop", count=90)
    r1.net.killRouterDaemons(["bgpd"])
    try:
        expect(session_up(tgen, False), "the session stays with bgpd stopped")
        r2_first_of_all(r2, False)
        # what goes with the session's end goes within these ten seconds
        full = rows_r2_has(evpn, True)
        topotest.run_and_expect(lambda: rows_of(r1) == full, False, count=10, wait=1)
        away = rows_of(r1)
        if meanwhile:
            meanwhile()
    finally:
        start_bgpd(r1, load=evpn)
    expect(session_up(tgen), "the session after the start", count=90)
    expect(blue_up(r1), "BLUE's session after the start", count=90)
    return away


def seen(evpn, where):
    "What the restart of a case left."
    assert (evpn, where) in SEEN, "the restart did not come to its end"
    return SEEN[(evpn, where)]


def without_evpn(r1):
    "r1 has no EVPN any more: no domain, no L3VNI and no such family."
    edits = [
        ("remove", RED_BGP.replace("frr-bgp:bgp", "frr-services:l3vpn"), None),
        ("remove", "/frr-services:services", None),
        ("remove", DEFAULT_BGP + "/neighbor-defaults/address-family/l2vpn-evpn", None),
    ]
    edits_ok(r1, edits)


def test_start(tgen):
    "Both routers have BLUE, r1's kernel holds all of r2's rows."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    start(tgen, SIZE)
    log = Log(r2, "bgpd")
    edit_ok(r2, "merge", BLUE, blue(r2))
    edit_ok(r2, "remove", BLUE_BGP + "/admin-state")
    expect(log.has("VRF BLUE: Startup timer expired"), "r2's startup window in BLUE")
    edit_ok(r1, "merge", BLUE, blue(r1))
    expect(blue_up(r1), "BLUE's session", count=60)
    expect(holds(r1, rows_r2_has(True, True)), "r2's rows", count=60)


@pytest.mark.parametrize("evpn, where", CASES, ids=IDS)
def test_rows_r2_took_away_leave(tgen, evpn, where):
    """bgpd is back: the kernel has what r2 has, long before the stale time of
    500 seconds."""
    r1 = tgen.gears["r1"]
    if not evpn and not SEEN.get("without evpn"):
        without_evpn(r1)
        SEEN["without evpn"] = True
    SEEN[(evpn, where)] = restart(tgen, evpn, where)
    expect(holds(r1, rows_r2_has(evpn, False)), "after the restart", count=60)


@pytest.mark.parametrize("evpn, where", CASES, ids=IDS)
def test_rows_of_the_restarter_stay(tgen, evpn, where):
    """Without bgpd the kernel keeps the rows of the VRF that is a restarter,
    with the EVPN instance also the hosts of the bridge domains, with RED what
    its routes forward through."""
    away, full = seen(evpn, where), rows_r2_has(evpn, True)
    names = [where] + {"default": ["hosts"], "RED": ["underlay of RED"]}.get(where, [])
    lost = {name: sorted(full[name] - away[name]) for name in names}
    assert not any(lost.values()), "without bgpd: %s" % lost


@pytest.mark.parametrize("evpn, where", CASES, ids=IDS)
def test_rows_nobody_ends_go_with_bgpd(tgen, evpn, where):
    """The rows of the VRFs that are no restarter go when bgpd stops, the imports
    of RED among them. The EVPN state goes too, unless its instance is one, or a
    route of RED that stays forwards through it."""
    away = seen(evpn, where)
    stay = [where]
    if where == "default":
        # the router MAC may outlive the imports that had it
        stay += ["hosts", "underlay of RED"]
    elif where == "RED":
        stay.append("underlay of RED")
    left = {name: sorted(rows) for name, rows in away.items() if name not in stay}
    assert not any(left.values()), "without bgpd: %s" % left


def test_back_without_graceful_restart(tgen):
    """bgpd was a restarter in vrf default when it stopped and is none when it
    comes back: the kernel has what r2 has, long before the stale time."""
    r1 = tgen.gears["r1"]
    away = restart(tgen, False, "default", lambda: restarter_in(r1, None))
    lost = rows_r2_has(False, True)["default"] - away["default"]
    assert not lost, "without bgpd: %s" % lost
    expect(holds(r1, rows_r2_has(False, False)), "after the restart", count=60)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
