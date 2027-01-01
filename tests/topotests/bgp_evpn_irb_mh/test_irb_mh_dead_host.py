#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
How long a host of the segment stays announced when it is gone, with the default times.

While both leaves are there a hm that does not answer is held for 10 s (unanswered-hold),
asked once more and withdrawn. Without the other leaf it is held for 18 minutes
(neigh-holdtime), and for the short time as soon as that leaf is back. A hm that answers
stays, whichever leaf hears it.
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
from lib import topotest
from lib.evpn_segment import unanswered_hold_ok, unanswered_hold_refused
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_mh_common import (
    HM_IP,
    HM_MEMBER,
    LEAF_MEMBER,
    LEAVES,
    case_config_loads,
    case_convergence,
    check_es,
    check_es_both,
    check_host_route,
    expect,
    hx_is_hm,
    mode1_dataplane,
    ping,
    start,
    stop,
    vip6,
)
from irb_mh_silent_host import (
    ADDRESSES,
    AGE,
    ANSWER,
    answers,
    configure_silent,
    heard_by,
    hold_time,
    restart,
    speaks_once,
    stays_announced,
    watch,
    words,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# unanswered-hold, as it is without a setting
SHORT = 10
# the kernel waits 5 s in front of its first questions, three a second apart
ASKED = 8
ASKED_AGAIN = 3
# the routes, two leaves that do not begin together, and a look each half second
SLACK = 8
# From the last word of hm on
GONE = AGE + ASKED + SHORT + ASKED_AGAIN + SLACK


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode1_dataplane)


def teardown_module(_mod):
    stop(get_topogen())


def _tgen():
    "The cases do not build on each other, one that fails skips no other."
    return get_topogen()


def gone(tgen, addresses=ADDRESSES):
    "Nobody announces hm"
    left = {ip: words(tgen, ip) for ip in addresses}
    there = any(any(said.values()) for said in left.values())
    return str(left) if there else None


def withdrawn_in(tgen, seconds, what):
    "hm is withdrawn within seconds. Returns how many it took."
    begin = time.monotonic()
    log, _ = watch(tgen, seconds, lambda: gone(tgen))
    took = time.monotonic() - begin
    logger.info("RESULT %s: withdrawn after %.1f s: %s", what, took, log)
    left = gone(tgen)
    assert left is None, "%s: after %d s: %s\n%s" % (what, took, left, "\n".join(log))
    return took


def is_back(tgen):
    "hm answers again, and not into the end of the last question to it."
    try:
        topotest.sleep(ANSWER, "the leaves ask once more when the other one withdraws")
    finally:
        answers(tgen, True)


def held(tgen, leaf):
    "leaf does not hear hm any more and holds its word"
    for ip in ADDRESSES:
        said = words(tgen, ip)[leaf]
        if said != "proxy":
            return "%s: %s says %s" % (ip, leaf, said)
    return None


def shown(leaf):
    return leaf.vtysh_cmd("show evpn json", isjson=True).get("unansweredHold")


def test_the_configuration_loads():
    case_config_loads(_tgen())


def test_evpn_convergence():
    case_convergence(_tgen())


def test_config():
    tgen = _tgen()
    configure_silent(tgen, None)
    for name in LEAVES:
        assert shown(tgen.gears[name]) == SHORT


@pytest.mark.parametrize(
    "sender", [None, "h1", "h2"], ids=["silence", "routed", "bridged"]
)
def test_it_dies(sender):
    "hm is gone and its links stay up. Somebody sends to it meanwhile, or nobody does."
    tgen = _tgen()
    speaks_once(tgen, "leaf1")
    answers(tgen, False)
    pings = []
    try:
        if sender:
            for ip in ADDRESSES:
                args = ["ping", "-n", "-q", "-i", "1", "-w", str(GONE), ip]
                pings.append(tgen.gears[sender].popen(args))
        took = withdrawn_in(tgen, GONE, "hm dies, %s" % (sender or "silence"))
        assert took > SHORT, "hm was not held: %.1f s" % took
    finally:
        for process in pings:
            process.terminate()
            process.communicate()
        is_back(tgen)
    speaks_once(tgen, "leaf1")


def test_its_server_loses_power():
    """Both links of hm go down. Each leaf has lost its port and the other leaf's route of
    the segment, and can not tell that from a restart of the other leaf: the longer time
    counts, and nobody can be asked behind it."""
    tgen = _tgen()
    hm = tgen.gears["hm"]
    speaks_once(tgen, "leaf1")
    for name in LEAVES:
        hold_time(tgen.gears[name], 30)
    for member in HM_MEMBER.values():
        hm.cmd_raises("ip link set %s down" % member)
    try:
        took = withdrawn_in(tgen, 30 + SLACK, "the links of hm go down")
        assert took > 30 - SLACK
    finally:
        for name in LEAVES:
            hold_time(tgen.gears[name], None)
        for member in HM_MEMBER.values():
            hm.cmd_raises("ip link set %s up" % member)
        expect(check_es_both, tgen, count=60)
        answers(tgen, True)
    speaks_once(tgen, "leaf1")


def test_it_moves():
    "hx at a port of leaf2 speaks with the MAC and the addresses of hm, which is silent."
    tgen = _tgen()
    hx = tgen.gears["hx"]
    speaks_once(tgen, "leaf1")
    answers(tgen, False)

    def moved():
        for ip in ADDRESSES:
            for leaf, there in (("leaf1", False), ("leaf2", True)):
                left = check_host_route(tgen, leaf, 100, ip, esi=None, present=there)
                if left:
                    return left
        return None

    try:
        hx_is_hm(tgen)
        expect(ping, hx, vip6(100))
        expect(moved, count=SLACK)
    finally:
        hx.cmd_raises("ip link set hx-eth0 down")
        answers(tgen, True)
    speaks_once(tgen, "leaf1")


@pytest.mark.parametrize("lost", ["port", "daemons"])
def test_it_dies_while_the_other_leaf_is_away(lost):
    """leaf2 is lost, by its port or as zebra and bgpd are away: leaf1 holds hm, for longer
    than it would beside leaf2, and until the short time and a question behind its return.
    """
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    speaks_once(tgen, "leaf1")

    def dies():
        expect(check_es, leaf1, peer=False, count=30)
        answers(tgen, False)
        stays_announced(tgen, GONE + SHORT, "hm dies without leaf2")

    try:
        if lost == "port":
            leaf2.cmd_raises("ip link set %s down" % LEAF_MEMBER["leaf2"])
            try:
                dies()
            finally:
                leaf2.cmd_raises("ip link set %s up" % LEAF_MEMBER["leaf2"])
        else:
            restart(tgen, "leaf2", ["zebra", "bgpd"], 1, None, meanwhile=dies)
        expect(check_es, leaf1, count=120)
        withdrawn_in(
            tgen, SHORT + ASKED + ASKED_AGAIN + SLACK, "leaf2 is back, %s" % lost
        )
    finally:
        is_back(tgen)
    expect(check_es_both, tgen, count=60)
    speaks_once(tgen, "leaf1")


def test_it_lives_while_a_leaf_is_away():
    """leaf1 hears hm. Its daemons are away for several times unanswered-hold, and its port
    stays up, so that hm goes on answering to it. leaf2 asks in vain and holds hm."""
    tgen = _tgen()
    speaks_once(tgen, "leaf1")
    restart(tgen, "leaf1", ["zebra", "bgpd"], AGE + GONE, None)
    stays_announced(tgen, GONE + SHORT, "leaf1 is back")
    expect(heard_by, tgen, "leaf1", count=60)


def test_it_dies_while_a_leaf_restarts():
    tgen = _tgen()
    speaks_once(tgen, "leaf1")
    try:
        restart(
            tgen,
            "leaf1",
            ["zebra", "bgpd"],
            10,
            None,
            meanwhile=lambda: answers(tgen, False),
        )
        expect(check_es, tgen.gears["leaf2"], count=120)
        withdrawn_in(tgen, GONE, "leaf1 is back")
    finally:
        is_back(tgen)
    speaks_once(tgen, "leaf1")


@pytest.mark.parametrize("seconds", [5, None], ids=["less", "removed"])
def test_the_setting_changes_while_hm_is_held(seconds):
    "The new time counts for a word that is held already."
    tgen = _tgen()
    for name in LEAVES:
        unanswered_hold_ok(tgen.gears[name], 300)
        assert shown(tgen.gears[name]) == 300
    try:
        speaks_once(tgen, "leaf1")
        answers(tgen, False)
        # leaf2 asks when leaf1 has heard nothing, and waits too
        stays_announced(tgen, GONE + ASKED, "300 s are set")
        assert held(tgen, "leaf1") is None
        for name in LEAVES:
            unanswered_hold_ok(tgen.gears[name], seconds)
            assert shown(tgen.gears[name]) == (seconds or SHORT)
        withdrawn_in(tgen, ASKED + SLACK, "%s is set" % seconds)
    finally:
        for name in LEAVES:
            unanswered_hold_ok(tgen.gears[name], None)
        is_back(tgen)
    speaks_once(tgen, "leaf1")


def test_a_longer_time_while_hm_is_held():
    tgen = _tgen()
    for name in LEAVES:
        unanswered_hold_ok(tgen.gears[name], 30)
    try:
        speaks_once(tgen, "leaf1")
        answers(tgen, False)
        # the kernel calls the other address stale at another time
        watch(tgen, GONE, lambda: held_one(tgen, HM_IP), [HM_IP])
        assert held_one(tgen, HM_IP) is None
        for name in LEAVES:
            unanswered_hold_ok(tgen.gears[name], 120)
        stays_announced(
            tgen,
            30 + ASKED + ASKED_AGAIN + SLACK,
            "120 s are set",
            addresses=[HM_IP],
        )
    finally:
        for name in LEAVES:
            unanswered_hold_ok(tgen.gears[name], None)
        is_back(tgen)
    speaks_once(tgen, "leaf1")


@pytest.mark.parametrize("setting", ["unanswered-hold", "neigh-holdtime"])
def test_a_longer_time_while_the_last_question_is_out(setting):
    """leaf1 is alone with hm and its time is over. The question that would end its word is
    out for 20 s, and meanwhile a longer time is set."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    requests = "sysctl -w net.ipv4.neigh.vlan100.ucast_solicit=%d"
    speaks_once(tgen, "leaf1")
    hold_time(leaf1, 1)
    leaf2.cmd_raises("ip link set %s down" % LEAF_MEMBER["leaf2"])
    leaf1.cmd_raises(requests % 20)
    try:
        expect(check_es, leaf1, peer=False, count=30)
        answers(tgen, False)
        log, _ = watch(tgen, GONE + 20, lambda: last_question(tgen), [HM_IP])
        assert last_question(tgen) is None, "\n".join(log)
        if setting == "neigh-holdtime":
            hold_time(leaf1, 600)
        else:
            unanswered_hold_ok(leaf1, 600)
        log = stays_announced(
            tgen, 20 + 2 * SLACK, "%s is 600" % setting, addresses=[HM_IP]
        )
        assert held_one(tgen, HM_IP) is None, "\n".join(log)
    finally:
        leaf1.cmd_raises(requests % 3)
        hold_time(leaf1, None)
        unanswered_hold_ok(leaf1, None)
        leaf2.cmd_raises("ip link set %s up" % LEAF_MEMBER["leaf2"])
        expect(check_es_both, tgen, count=60)
        is_back(tgen)
    speaks_once(tgen, "leaf1")


def test_a_shorter_neigh_holdtime_does_not_count():
    "leaf2's port is down, and the time for that is below unanswered-hold."
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    speaks_once(tgen, "leaf1")
    hold_time(leaf1, 1)
    leaf2.cmd_raises("ip link set %s down" % LEAF_MEMBER["leaf2"])
    try:
        expect(check_es, leaf1, peer=False, count=30)
        answers(tgen, False)
        ip = ADDRESSES[0]
        watch(tgen, GONE, lambda: held_one(tgen, ip), [ip])
        begin = time.monotonic()
        watch(tgen, GONE, lambda: gone(tgen, [ip]), [ip])
        took = time.monotonic() - begin
        assert gone(tgen, [ip]) is None
        assert took > SHORT - 1, "%s was held for %.1f s" % (ip, took)
        withdrawn_in(tgen, GONE, "the other address")
    finally:
        hold_time(leaf1, None)
        leaf2.cmd_raises("ip link set %s up" % LEAF_MEMBER["leaf2"])
        expect(check_es_both, tgen, count=60)
        is_back(tgen)
    speaks_once(tgen, "leaf1")


def held_one(tgen, ip):
    said = words(tgen, ip)["leaf1"]
    return None if said == "proxy" else str(said)


def last_question(tgen):
    "leaf1 holds the word of hm, and its kernel asks hm once more"
    left = held_one(tgen, HM_IP)
    if left:
        return left
    rows = tgen.gears["leaf1"].cmd_raises("ip -j neigh show %s dev vlan100" % HM_IP)
    states = [row.get("state") for row in json.loads(rows)]
    return None if states == [["PROBE"]] else "%s: %s" % (HM_IP, states)


@pytest.mark.parametrize("seconds", [0, 4, 86401])
def test_a_time_out_of_range_is_refused(seconds):
    leaf1 = _tgen().gears["leaf1"]
    unanswered_hold_refused(leaf1, seconds)
    assert shown(leaf1) == SHORT


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
