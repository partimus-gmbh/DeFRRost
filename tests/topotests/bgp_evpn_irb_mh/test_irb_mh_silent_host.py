#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A host of the segment that says nothing by itself stays announced while it answers.

The hold time is short here. hm is asked by the leaf that hears it whenever the
kernel's row of it has grown old, so it stays announced past the hold time, when the
daemons of that leaf restart and when its port goes down. Its answers go to one leaf:
when they go to the other one from now on, that one has it. A hm that is really gone is
withdrawn by both behind the hold time.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_mh_common import (
    HM_IP,
    HM_IP6,
    LEAF_MEMBER,
    case_config_loads,
    case_convergence,
    check_es_both,
    expect,
    hm_announce,
    loss_probe,
    mode1_dataplane,
    ping,
    set_active,
    start,
    stop,
    vip6,
)
from irb_mh_silent_host import (
    ADDRESSES,
    AGE,
    ANSWER,
    answers,
    asks_no_more,
    configure_silent,
    graceful,
    heard_by,
    restart,
    speaks_once,
    stays_announced,
    watch,
    words,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

HOLD = 30


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode1_dataplane)


def teardown_module(_mod):
    stop(get_topogen())


def _tgen():
    "The cases do not build on each other, one that fails skips no other."
    return get_topogen()


def reached(tgen, what):
    "The first packets to the silent hm, bridged by leaf2 and routed by leaf1"
    for src, ip in (("h2", HM_IP), ("h2", HM_IP6), ("h1", HM_IP), ("h1", HM_IP6)):
        lost = loss_probe(tgen, src, ip, what, 3)
        assert lost == 0, "%s: %d of 30 from %s to %s are lost" % (what, lost, src, ip)


def test_the_configuration_loads():
    case_config_loads(_tgen())


def test_evpn_convergence():
    case_convergence(_tgen())


def test_config():
    configure_silent(_tgen(), HOLD)


def test_a_silent_host_stays():
    "For twice the time in which its row ages, the hold time runs out and it is given up."
    tgen = _tgen()
    speaks_once(tgen, "leaf1")
    stays_announced(tgen, 2 * (AGE + HOLD + ANSWER), "hm is silent")
    expect(heard_by, tgen, "leaf1")
    reached(tgen, "hm was silent")


def test_the_answers_go_to_the_other_leaf():
    "hm's bond sends through its other member from now on, and hm itself says nothing."
    tgen = _tgen()
    speaks_once(tgen, "leaf1")
    set_active(tgen, "leaf2")
    stays_announced(
        tgen,
        AGE + HOLD + 2 * ANSWER,
        "hm sends to leaf2",
        lambda: heard_by(tgen, "leaf2"),
    )
    assert heard_by(tgen, "leaf2") is None
    reached(tgen, "hm sends to leaf2")


@pytest.mark.parametrize("kept", [False, True], ids=["plain", "graceful"])
@pytest.mark.parametrize("daemons", [["bgpd"], ["zebra", "bgpd"]], ids=["bgpd", "all"])
def test_the_other_leaf_restarts(daemons, kept):
    """The leaf that hears hm restarts while hm is silent. It hears hm again behind
    that, without a word of hm."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]

    speaks_once(tgen, "leaf1")
    if kept:
        graceful(leaf1, True)
    try:
        # the row of hm is old, or is being asked for
        stays_announced(tgen, AGE, "hm is silent")
        restart(tgen, "leaf1", daemons, 10, HOLD, kept)
        stays_announced(tgen, AGE + HOLD + 2 * ANSWER, "leaf1 is back")
        expect(check_es_both, tgen)
        expect(heard_by, tgen, "leaf1", count=60)
        reached(tgen, "leaf1 has restarted")
    finally:
        if kept:
            graceful(leaf1, False)


def test_the_port_of_the_leaf_goes_down():
    "leaf2 has never heard hm, and does so once leaf1's port is down."
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]

    speaks_once(tgen, "leaf1")
    stays_announced(tgen, AGE, "hm is silent")
    leaf1.cmd_raises("ip link set %s down" % LEAF_MEMBER["leaf1"])
    try:

        def leaf2_hears():
            for ip in ADDRESSES:
                said = words(tgen, ip)
                if said["leaf2"] != "active" or said["leaf1"] == "active":
                    return "%s: %s" % (ip, said)
            return None

        stays_announced(tgen, 30, "leaf1's port is down", leaf2_hears)
        assert leaf2_hears() is None
        stays_announced(tgen, AGE + HOLD + ANSWER, "leaf1's port is down")
        reached(tgen, "leaf1's port is down")
    finally:
        leaf1.cmd_raises("ip link set %s up" % LEAF_MEMBER["leaf1"])
        expect(check_es_both, tgen)


@pytest.mark.parametrize("ip", ADDRESSES, ids=["ipv4", "ipv6"])
def test_a_host_answers_while_its_word_is_held(ip):
    """hm does not answer, and leaf1 holds its word. hm is back in the hold time: leaf1
    hears it at once, and nobody withdraws hm between the two. One address at a time: the
    kernel lets the two grow old up to 30 s apart, as long as the hold time is here."""
    tgen = _tgen()

    def leaf1_holds():
        said = words(tgen, ip)["leaf1"]
        return None if said == "proxy" else str(said)

    def leaf1_hears():
        return heard_by(tgen, "leaf1", [ip])

    speaks_once(tgen, "leaf1")
    answers(tgen, False)
    try:
        stays_announced(tgen, AGE + ANSWER, "hm does not answer", leaf1_holds, [ip])
        assert leaf1_holds() is None
    finally:
        answers(tgen, True)
    hm_announce(tgen)
    expect(ping, tgen.gears["hm"], vip6(100))
    stays_announced(tgen, HOLD, "hm answers again", leaf1_hears, [ip])
    assert leaf1_hears() is None
    stays_announced(tgen, HOLD + ANSWER, "hm has answered", addresses=[ip])


def test_a_host_that_is_gone_is_withdrawn():
    """hm stops to answer. It stays announced for the hold time, by a proxy route, and
    then both leaves withdraw it."""
    tgen = _tgen()
    speaks_once(tgen, "leaf1")
    answers(tgen, False)
    begin = time.monotonic()
    try:

        def gone():
            left = {ip: words(tgen, ip) for ip in ADDRESSES}
            there = any(any(said.values()) for said in left.values())
            return str(left) if there else None

        log, _ = watch(tgen, AGE + 2 * (HOLD + ANSWER), gone)
        took = time.monotonic() - begin
        assert gone() is None, "after %d s: %s\n%s" % (took, gone(), "\n".join(log))
        assert took > HOLD, "withdrawn after %d s:\n%s" % (took, "\n".join(log))
        # hm speaks once when it is back: not into the end of the last question
        expect(asks_no_more, tgen.gears["leaf1"])
    finally:
        answers(tgen, True)
    speaks_once(tgen, "leaf1")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
