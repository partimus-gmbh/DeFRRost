#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra's record of a graceful restart after zebra or a VRF went and came
back while bgpd ran on.

zebra keeps the routes of a bgpd that stopped when it has a graceful
restart record of the VRF, which bgpd makes with its first message. A zebra
that started again, and a VRF that came back with another number, have none
before bgpd makes it again. Each case first looks for the record and then
stops bgpd: the kernel keeps r2's routes and MACs.

RED follows vrf default, from whose neighbors its EVPN routes come, unless it has
a mode of its own. If that is not the one of a restarter RED's routes go when bgpd
stops, and the EVPN state, which is that of vrf default, stays.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, VRF_LIST

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    Log,
    RED_BGP,
    RED_GONE,
    RED_KEPT,
    Size,
    VNIS,
    backends,
    deferred,
    expect,
    neighbor,
    net_of,
    r1_holds,
    r1_mode,
    r2_end_of_rib,
    r2_first_ones,
    received,
    selected,
    session_up,
    session_without_r_bit,
    settled,
    show,
    start,
    start_bgpd,
    tenant_rows,
    topology,
    zebra_complete,
    zebra_record,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SIZE = Size(macs=5, nets=5)
# r2's prefixes at r1: the MACs, a multicast route for each VNI, RED's networks
EVPN = len(VNIS) * (SIZE.macs + 1) + 2
BLUE = "/frr-vrf:vrf[name='BLUE']"
# how r1 is a restarter (r1_mode()), and where RED says that it is none
RED_GOES = ("tenant disables", "tenant helps")
WAYS = ("instances", "neighbor", "tenant") + RED_GOES


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = topology(request.module.__name__, SIZE)
    yield tgen
    tgen.stop_topology()


def has_record(r1, vrf, there=True):
    "A check: zebra has a graceful restart record of bgpd for vrf, or none."

    def check():
        got = zebra_record(r1, vrf)
        return None if (got is not None) == there else "%s's record: %s" % (vrf, got)

    return check


def client_gone(r1):
    "zebra has no connected client bgpd."
    for client in show(r1, "show zebra client json", daemon="zebra").get("bgp", []):
        if client.get("fileDescriptor", -1) >= 0 and "connectTime" in client:
            return "bgpd is still connected"
    return None


def restart_zebra(r1, meanwhile=None):
    "r1's zebra stops, meanwhile() runs, zebra starts again."
    r1.net.killRouterDaemons(["zebra"])
    expect(zebra_backend_gone(r1), "zebra did not stop")
    if meanwhile:
        meanwhile()
    # a load of the configuration would reach bgpd too: only zebra is new
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert not error, "starting zebra: %s" % error
    expect(backends(r1), "zebra is no backend again", count=90)


def zebra_backend_gone(r1):
    def check():
        missing = backends(r1, ["zebra"])()
        return None if missing else "zebra is still a backend"

    return check


def kept_without_bgpd(tgen, where):
    """r1's bgpd, a restarter by where, stops: the kernel keeps all rows of r2
    for ten seconds, but RED's go if RED is no restarter. bgpd starts again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    red_stays = where not in RED_GOES
    expect(r1_holds(r1, SIZE, gone=True), "before the stop of bgpd", count=60)
    holds = r1_holds(r1, SIZE, gone=True, tenant=red_stays)
    r2_end_of_rib(r2, False)
    r1.net.killRouterDaemons(["bgpd"])
    try:
        expect(session_up(tgen, False), "the session stays with bgpd stopped")
        expect(lambda: client_gone(r1), "bgpd is stopped", count=20)
        _, held = topotest.run_and_expect(
            lambda: holds() is None, False, count=10, wait=1
        )
        assert held, "with bgpd stopped: %s" % holds()
        left = tenant_rows(r1)
        assert red_stays or not left, "RED is no restarter: %s" % left
    finally:
        start_bgpd(r1)
        expect(session_up(tgen), "the session after the start", count=90)
        r2_end_of_rib(r2, True)
    # RED's rows after a restart are the matter of the suite of their order
    holds = r1_holds(r1, SIZE, gone=True, tenant=False)
    expect(holds, "after the start of bgpd", count=90)


def restarter(tgen, where):
    "r1 is a restarter by where and holds what r2 has."
    r1 = tgen.gears["r1"]
    # the session starts anew: r1 has all of r2's rows whatever happened before
    r1_mode(r1, None)
    expect(session_up(tgen), "the session as a helper")
    r1_mode(r1, where)
    expect(session_without_r_bit(r1), "the session as a restarter", count=60)
    expect(r1_holds(r1, SIZE, gone=True), "as a restarter", count=60)


def waiting_bgpd(tgen):
    """r1's bgpd starts again and waits for r2's End-of-RIB, which r2 holds
    back, with all of r2's routes."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2_end_of_rib(r2, False)
    r1.net.killRouterDaemons(["bgpd"])
    expect(session_up(tgen, False), "the session stays with bgpd stopped")
    start_bgpd(r1)
    expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
    expect(received(r1, EVPN, SIZE.nets), "r2's routes at r1", count=60)
    expect(deferred(r1, net_of(1)), "r1 does not defer", count=5)
    expect(has_record(r1, "default"), "r1 waits", count=10)


def test_start(tgen):
    "r1 holds r2's routes. It is no restarter: zebra has no record."
    start(tgen, SIZE)
    assert zebra_record(tgen.gears["r1"], "default") is None, "a record by default"


@pytest.mark.parametrize("where", WAYS)
def test_kept_before_zebra_restarts(tgen, where):
    "The rows stay in a restart of bgpd at a zebra that ran all the time."
    restarter(tgen, where)
    expect(has_record(tgen.gears["r1"], "default"), "as a restarter", count=10)
    red = has_record(tgen.gears["r1"], "RED", there=where not in RED_GOES)
    expect(red, "RED", count=10)
    kept_without_bgpd(tgen, where)


@pytest.mark.parametrize("where", ["instances", "neighbor"])
def test_record_at_a_new_zebra(tgen, where):
    "A zebra that started again has the record of vrf default."
    r1 = tgen.gears["r1"]
    restarter(tgen, where)
    restart_zebra(r1)
    expect(r1_holds(r1, SIZE, gone=True), "after zebra's start", count=90)
    expect(has_record(r1, "default"), "after zebra's start", count=20)


@pytest.mark.parametrize("where", WAYS)
def test_kept_after_zebra_restarted(tgen, where):
    "zebra starts again, then bgpd stops: the rows stay."
    r1 = tgen.gears["r1"]
    restarter(tgen, where)
    restart_zebra(r1)
    expect(r1_holds(r1, SIZE, gone=True), "after zebra's start", count=90)
    kept_without_bgpd(tgen, where)


@pytest.mark.parametrize("where", ["neighbor", "tenant", "tenant disables"])
def test_kept_with_a_record_said_since(tgen, where):
    """zebra starts again and BLUE, whose neighbor never comes, becomes a
    restarter too. Then bgpd stops: the rows stay, vrf default was a restarter
    all the time, and RED with it or not."""
    r1 = tgen.gears["r1"]
    restarter(tgen, where)
    restart_zebra(r1)
    expect(r1_holds(r1, SIZE, gone=True), "after zebra's start", count=90)
    r1.cmd_raises("ip link add BLUE type vrf table 20")
    r1.cmd_raises("ip link set BLUE up")
    try:
        bgp = {
            "autonomous-system": 65000,
            "router-id": "192.168.2.1",
            "neighbor": [{"address": "192.168.2.2", "remote-as": 65000}],
        }
        entry = {"name": "BLUE", "type": "underlay", "frr-bgp:bgp": bgp}
        edit_ok(r1, "merge", BLUE, {"frr-vrf:vrf": [entry]})
        gr = {"graceful-restart": {"mode": "restarter"}}
        edit_ok(r1, "merge", BLUE + "/frr-bgp:bgp", {"frr-bgp:bgp": gr})
        expect(has_record(r1, "BLUE"), "BLUE is a restarter", count=20)
        kept_without_bgpd(tgen, where)
    finally:
        edit_ok(r1, "remove", BLUE)
        r1.cmd_raises("ip link del BLUE")


def test_no_record_without_the_mode(tgen):
    "The mode is taken away: no record, also at a new zebra."
    r1 = tgen.gears["r1"]
    r1_mode(r1, None)
    expect(has_record(r1, "default", there=False), "as a helper", count=20)
    restart_zebra(r1)
    expect(r1_holds(r1, SIZE, gone=True), "after zebra's start", count=90)
    assert zebra_record(r1, "default") is None, "a record for a helper"


def test_vrf_comes_back(tgen):
    "RED goes and comes back with another number: zebra has its record."
    r1 = tgen.gears["r1"]
    restarter(tgen, "instances")
    kept_without_bgpd(tgen, "instances")
    expect(has_record(r1, "RED"), "RED's record", count=20)
    r1.cmd_raises("ip link del RED")
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    r1.cmd_raises("ip link set br4001 master RED")
    expect(r1_holds(r1, SIZE, gone=True), "RED is back", count=60)
    expect(has_record(r1, "RED"), "RED is back", count=20)


def test_nothing_complete_in_a_new_wait(tgen):
    """bgpd starts again and waits, after a restart in which all was complete:
    zebra's record says of no family that it is complete."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    restarter(tgen, "instances")
    waiting_bgpd(tgen)
    r2_end_of_rib(r2, True)
    families = ("ipv4", "l2vpn")
    expect(zebra_complete(r1, "default", families), "the first restart", count=60)
    waiting_bgpd(tgen)
    got = zebra_record(r1, "default")
    r2_end_of_rib(r2, True)
    expect(selected(r1, net_of(1)), "vrf default's routes", count=30)
    assert not any(got.values()), "complete while bgpd waits: %s" % got
    expect(zebra_complete(r1, "default", families), "the second restart", count=60)


@pytest.mark.parametrize("commits", [1, 2])
def test_mode_changes_during_the_wait(tgen, commits):
    """Graceful restart moves from all instances to the neighbor in one commit
    while bgpd waits, or is switched off and on again in two: at the end the
    kernel has what r2 has, and nothing of what it took away."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2_first_ones(r2, SIZE, True)
    restarter(tgen, "instances")
    settled(r1_holds(r1, SIZE, gone=True), "before the restart")
    r2_end_of_rib(r2, False)
    r1.net.killRouterDaemons(["bgpd"])
    expect(session_up(tgen, False), "the session stays with bgpd stopped")
    r2_first_ones(r2, SIZE, False)
    try:
        start_bgpd(r1)
        expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
        expect(deferred(r1, net_of(1)), "r1 does not defer", count=20)
        if commits == 1:
            r1_mode(r1, "neighbor")
        else:
            r1_mode(r1, None)
            r1_mode(r1, "instances")
        r2_end_of_rib(r2, True)
        expect(session_up(tgen), "the session after the change", count=60)
        expect(selected(r1, net_of(1)), "vrf default's routes", count=60)
        expect(r1_holds(r1, SIZE), "after the wait", count=60)
    finally:
        r2_end_of_rib(r2, True)
        r2_first_ones(r2, SIZE, True)


def test_zebra_restarts_during_the_wait(tgen):
    """zebra starts again during the wait. It says that it kept nothing, so
    there is nothing to protect: the wait ends without r2's End-of-RIB, and
    zebra hears of its end."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    restarter(tgen, "instances")
    waiting_bgpd(tgen)
    restart_zebra(r1)
    expect(selected(r1, net_of(1)), "waits at a zebra that kept nothing", count=30)
    expect(selected(r1, RED_KEPT, "RED"), "RED's import", count=30)
    r2_end_of_rib(r2, True)
    expect(r1_holds(r1, SIZE, gone=True), "after the wait", count=60)
    expect(zebra_complete(r1, "default", ("ipv4", "l2vpn")), "its end", count=20)


def test_zebra_away_at_the_end_of_the_wait(tgen):
    "The wait ends while zebra is away: the zebra that comes hears of it."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    waiting_bgpd(tgen)

    def end_of_rib():
        r2_end_of_rib(r2, True)
        expect(selected(r1, net_of(1)), "vrf default's routes", count=30)

    restart_zebra(r1, end_of_rib)
    expect(selected(r1, RED_KEPT, "RED"), "RED's import", count=30)
    expect(r1_holds(r1, SIZE, gone=True), "after the wait", count=60)
    expect(zebra_complete(r1, "default", ("ipv4", "l2vpn")), "its end", count=20)


@pytest.mark.parametrize("where", RED_GOES)
def test_tenant_without_the_mode_does_not_wait(tgen, where):
    """RED is no restarter: zebra kept none of its routes, and each is back when
    it is received. r2's End-of-RIB, which vrf default waits for, is not there."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    restarter(tgen, where)
    waiting_bgpd(tgen)
    want = {RED_KEPT, RED_GONE, "router MAC", "next hop"}
    try:
        topotest.expect_within(
            lambda: tenant_rows(r1), want, 10, "RED's rows while vrf default waits"
        )
        expect(deferred(r1, net_of(1)), "vrf default does not wait", count=5)
    finally:
        r2_end_of_rib(r2, True)
    expect(r1_holds(r1, SIZE, gone=True), "after the wait", count=60)


CE = "/frr-vrf:vrf[name='CE']"
# r1's address in RED and that of its neighbor CE, a VRF of r2
RED_PEER = {"r1": "192.168.2.1", "r2": "192.168.2.2"}


def customer(tgen, on):
    "RED has the neighbor CE, or not."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    if not on:
        edit_ok(r1, "remove", RED_BGP + "/neighbor[address='%s']" % RED_PEER["r2"])
        edit_ok(r2, "remove", CE)
        r2.cmd_raises("ip link del CE")
        return
    r2.cmd_raises("ip link add CE type vrf table 20")
    r2.cmd_raises("ip link set CE up")
    for name, vrf in (("r1", "RED"), ("r2", "CE")):
        router = tgen.gears[name]
        router.cmd_raises("ip link set %s-eth1 master %s" % (name, vrf))
        router.cmd_raises("ip addr replace %s/24 dev %s-eth1" % (RED_PEER[name], name))
    unicast = {
        "ebgp-requires-policy": False,
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
        },
    }
    red = dict(unicast, neighbor=[{"address": RED_PEER["r2"], "remote-as": 65001}])
    ce = dict(unicast, neighbor=[{"address": RED_PEER["r1"], "remote-as": 65000}])
    ce.update({"autonomous-system": 65001, "router-id": RED_PEER["r2"]})
    entry = {"name": "CE", "type": "underlay", "frr-bgp:bgp": ce}
    edit_ok(r2, "merge", CE, {VRF_LIST: [entry]})
    edit_ok(r1, "merge", RED_BGP, {"frr-bgp:bgp": red})


def customer_up(r1):
    "A check: RED's session to CE is Established."

    def check():
        state = neighbor(r1, RED_PEER["r2"], "RED").get("bgpState")
        return None if state == "Established" else "CE: %s" % state

    return check


@pytest.mark.parametrize("where", RED_GOES)
def test_tenant_without_the_mode_ends_behind_evpn(tgen, where):
    """RED is no restarter and has a neighbor, CE. CE gets End-of-RIB behind the
    route that RED imports from EVPN, and only when vrf default has all of them."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    restarter(tgen, where)
    end = "End-of-RIB for IPv4 Unicast from %s in vrf CE" % RED_PEER["r1"]
    before = Log(r2, "bgpd")
    customer(tgen, True)
    try:
        expect(customer_up(r1), "CE's session", count=60)
        expect(before.has(end), "r1's End-of-RIB before its restart", count=60)
        r2.vtysh_cmd("debug bgp updates in")
        log = Log(r2, "bgpd")
        waiting_bgpd(tgen)
        expect(customer_up(r1), "CE's session", count=60)
        topotest.sleep(5, "r1 sends CE what it has")
        assert log.has(end)() is not None, "End-of-RIB while vrf default waits"
        r2_end_of_rib(r2, True)
        expect(log.has(end), "r1's End-of-RIB at CE", count=60)
        lines = log.text().splitlines()
        ends = [n for n, line in enumerate(lines) if end in line]
        route = " rcvd %s" % RED_KEPT
        first = [
            n
            for n, line in enumerate(lines)
            if route in line and RED_PEER["r1"] in line
        ]
        assert first, "CE has not got %s" % RED_KEPT
        assert first[0] < ends[0], "End-of-RIB before the route"
        assert len(ends) == 1, "%d End-of-RIBs" % len(ends)
    finally:
        r2_end_of_rib(r2, True)
        r2.vtysh_cmd("no debug bgp updates in")
        customer(tgen, False)
    expect(r1_holds(r1, SIZE, gone=True), "after the wait", count=60)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
