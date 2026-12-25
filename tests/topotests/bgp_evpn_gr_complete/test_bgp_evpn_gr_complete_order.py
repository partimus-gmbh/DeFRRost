#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd restarts gracefully and tells zebra that its routes are complete:
zebra then removes what was not sent again. What r2 still sends must be at
zebra by then.

Each restart of r1's bgpd goes the same way: r2 holds its End-of-RIB back,
r1's bgpd is stopped, r2 withdraws one host of each bridge domain, one
unicast route and one network of RED, r1's bgpd starts and receives all.
Then r2 sends its End-of-RIB and r1's bgpd selects. Monitors of the kernel
run from before the stop to the end.

A restart with zebra stopped at the End-of-RIB queues what bgpd selects:
the socket to zebra is full, whatever the speed of the runner. In a restart
with a running zebra the time between two things bgpd sends is seen.

Nothing r2 still has is deleted from r1's kernel at any time, and what r2
withdrew is gone at the end. r1 is a restarter by the mode of all its
instances, then zebra has a record of a graceful restart of RED too, or by
the mode of its neighbor r2, then it has one of vrf default only: RED
switches graceful restart off, and its rows go once, with the old bgpd.
"""

import datetime
import os
import re
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    ALL,
    L3VNI,
    Log,
    RED_KEPT,
    Size,
    VNIS,
    Watch,
    ZebraStopped,
    deferred,
    expect,
    gaps_told,
    fdb_macs,
    mac_of,
    macs_selected,
    net_of,
    queued,
    r1_holds,
    r1_mode,
    r2_end_of_rib,
    r2_first_ones,
    received,
    selected,
    session_up,
    session_without_r_bit,
    settled,
    start,
    start_bgpd,
    tenant_rows,
    topology,
    unicast_rows,
    zebra_complete,
    zebra_record,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# zebra's socket holds about 2700 messages before bgpd's queue fills
SIZE = Size(macs=1500, nets=1000)
# what each restart left for the tests after it: {name: {...}}
SEEN = {}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = topology(request.module.__name__, SIZE)
    yield tgen
    tgen.stop_topology()


def restart(tgen, name, where, stopped):
    """r1, a restarter by where, restarts its bgpd as the head of this file
    says, with zebra stopped at the End-of-RIB or not. Leaves in SEEN[name]
    the gaps in the kernel, when a row was deleted, when bgpd was started and
    bgpd's log."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    SEEN.pop(name, None)
    # the session starts anew: r1 has all of r2's rows whatever happened before
    r1_mode(r1, None)
    expect(session_up(tgen), "the session as a helper")
    r1_mode(r1, where)
    r2_first_ones(r2, SIZE, True)
    expect(session_without_r_bit(r1), "the session as a restarter", count=60)
    settled(r1_holds(r1, SIZE, gone=True), "before the restart", count=120)
    r2_end_of_rib(r2, False)
    with Watch(tgen) as watch:
        log = Log(r1, "bgpd")
        r1.net.killRouterDaemons(["bgpd"])
        expect(session_up(tgen, False), "the session stays with bgpd stopped")
        r2_first_ones(r2, SIZE, False)
        started = datetime.datetime.now()
        start_bgpd(r1)
        expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
        # the MACs, a multicast route for each VNI, the network of RED
        evpn = len(VNIS) * SIZE.macs + 1
        expect(received(r1, evpn, SIZE.nets - 1), "r2's routes at r1", count=60)
        expect(deferred(r1, net_of(1)), "r1 does not defer", count=5)
        if stopped:
            with ZebraStopped(r1):
                r2_end_of_rib(r2, True)
                expect(selected(r1, net_of(1)), "the unicast routes", count=30)
                expect(macs_selected(r1, SIZE), "the MACs", count=30)
                assert queued(r1), "nothing queued for zebra"
        else:
            r2_end_of_rib(r2, True)
        expect(selected(r1, RED_KEPT, "RED"), "RED's import", count=30)
        expect(r1_holds(r1, SIZE, tenant=False), "at the end of the restart", count=60)
        expect(
            zebra_complete(r1, "default", ("ipv4", "l2vpn")),
            "zebra's record of vrf default",
            count=30,
        )
        red = zebra_record(r1, "RED")
        assert (red is not None) == (where == "instances"), "RED's record: %s" % red
        # RED's rows have as long to come back. Their tests judge them.
        topotest.run_and_expect(r1_holds(r1, SIZE), None, count=30, wait=1)
    SEEN[name] = {
        "gaps": watch.gaps(),
        "deletes": watch.deletes(),
        "lost": watch.lost,
        "started": started,
        "log": log.text(),
    }


def no_gaps(name, tool, mine):
    """No row mine(row) holds for was deleted in the restart name, as the
    monitor of tool saw it."""
    assert name in SEEN, "the restart did not come to its end"
    gaps = {row: gap for row, gap in SEEN[name]["gaps"].items() if mine(row)}
    lost = tool in SEEN[name]["lost"]
    assert not gaps, gaps_told(gaps, lost)
    assert not lost, "the monitor missed changes, a gap may be one"


def goes_once(name, tool, row):
    """row was deleted in the restart name before bgpd was started again, not later,
    and came back: nothing takes it again at the end of a wait."""
    assert name in SEEN, "the restart did not come to its end"
    seen = SEEN[name]
    assert tool not in seen["lost"], "the monitor missed changes"
    deletes = seen["deletes"].get(row, [])
    assert deletes, "%s was not deleted" % row
    # the kernel tells of a MAC address of a bridge port more than once
    assert (
        max(deletes) < seen["started"]
    ), "%s was deleted at %s, bgpd started at %s" % (
        row,
        max(deletes),
        seen["started"],
    )
    assert seen["gaps"][row] is not None, "%s did not come back" % row


def kept_mac(row):
    "Whether row is a MAC that r2 has during the restart."
    return row in {
        "vxlan%d %s" % (vni, mac_of(vni, host))
        for vni in VNIS
        for host in range(1, SIZE.macs)
    }


KEPT_NETS = {net_of(number) for number in range(1, SIZE.nets)}


def test_start(tgen):
    "r1's kernel holds r2's hosts, routes and RED's import."
    start(tgen, SIZE)


def test_restart_zebra_stopped(tgen):
    "A restart with everything queued: what r2 withdrew is gone at its end."
    restart(tgen, "stopped", "instances", stopped=True)


def test_macs_zebra_stopped(tgen):
    "No MAC that r2 still has was deleted."
    no_gaps("stopped", "bridge", kept_mac)


def test_unicast_zebra_stopped(tgen):
    "No unicast route that r2 still has was deleted."
    no_gaps("stopped", "ip", lambda row: row in KEPT_NETS)


def test_one_walk(tgen):
    """6000 deferred routes (each MAC in the EVPN table and in the table of
    its VNI) are fewer than the 10000 of a batch: one walk selects them."""
    assert "stopped" in SEEN, "the restart did not come to its end"
    walks = re.findall(
        r"VRF default: Started doing BGP deferred path selection for L2VPN EVPN",
        SEEN["stopped"]["log"],
    )
    assert len(walks) == 1, "%d walks over the EVPN tables" % len(walks)


def test_restart_zebra_runs(tgen):
    "A restart with a running zebra, RED has a record at zebra."
    restart(tgen, "record", "instances", stopped=False)


def test_macs_zebra_runs(tgen):
    "No MAC that r2 still has was deleted."
    no_gaps("record", "bridge", kept_mac)


def test_tenant_router_mac(tgen):
    "r2's router MAC of RED was not deleted."
    no_gaps("record", "bridge", lambda row: row == "router MAC")


def test_tenant_next_hop(tgen):
    "r2's next hop entry of RED was not deleted."
    no_gaps("record", "ip", lambda row: row == "next hop")


def test_tenant_route(tgen):
    "RED's import was not deleted."
    no_gaps("record", "ip", lambda row: row == RED_KEPT)


def test_restart_neighbor_mode(tgen):
    "A restart by the mode of the neighbor. RED disables it and has no record."
    restart(tgen, "no record", "tenant disables", stopped=False)


def test_macs_neighbor_mode(tgen):
    "No MAC that r2 still has was deleted: they are vrf default's, not RED's."
    no_gaps("no record", "bridge", kept_mac)


def test_tenant_without_record_router_mac(tgen):
    "r2's router MAC of RED goes with the old bgpd and comes back."
    goes_once("no record", "bridge", "router MAC")


def test_tenant_without_record_next_hop(tgen):
    "r2's next hop entry of RED goes with the old bgpd and comes back."
    goes_once("no record", "ip", "next hop")


def test_tenant_without_record_route(tgen):
    "RED's import goes with the old bgpd and comes back."
    goes_once("no record", "ip", RED_KEPT)


def test_restart_fib_suppress(tgen):
    """A restart where r1 advertises a route only after zebra installed it,
    with everything queued."""
    leaf = {"advertise-after-fib-install": True}
    edit_ok(
        tgen.gears["r1"],
        "merge",
        "/frr-bgp:bgp",
        {"frr-bgp:bgp": {"all-instances": leaf}},
    )
    restart(tgen, "suppress", "instances", stopped=True)


def test_macs_fib_suppress(tgen):
    "No MAC that r2 still has was deleted."
    no_gaps("suppress", "bridge", kept_mac)


def test_unicast_fib_suppress(tgen):
    "No unicast route that r2 still has was deleted."
    no_gaps("suppress", "ip", lambda row: row in KEPT_NETS)


def test_restart_not_graceful(tgen):
    """Without graceful restart zebra keeps nothing of a stopped bgpd, and
    has all of it again after the start."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "remove", ALL + "/advertise-after-fib-install")
    r1_mode(r1, None)
    r2_first_ones(tgen.gears["r2"], SIZE, True)
    expect(session_up(tgen), "the session as a helper")
    expect(r1_holds(r1, SIZE, gone=True), "before the stop", count=120)
    r1.net.killRouterDaemons(["bgpd"])

    def nothing_left():
        left = unicast_rows(r1) | tenant_rows(r1)
        for vni in VNIS + (L3VNI,):
            left |= fdb_macs(r1, "vxlan%d" % vni)
        return None if not left else "%d rows of r2" % len(left)

    expect(nothing_left, "after the stop of bgpd", count=60)
    start_bgpd(r1)
    expect(r1_holds(r1, SIZE, gone=True), "after the start", count=120)
    assert zebra_record(r1, "default") is None, "a record without graceful restart"


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
