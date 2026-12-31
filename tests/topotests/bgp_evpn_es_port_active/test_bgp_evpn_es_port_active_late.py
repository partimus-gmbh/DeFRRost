#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The preferred leaf of a port-active segment has its link back, and the server does not
speak LACP on it yet.

- The leaf waits for that with its link up. It is announced, and serves, when it and the
  server hear each other. Till then the other leaf serves, however long that is, and the
  server is without either for no longer than at a plain return.
- That the leaf hears the server is not enough.
- When the other leaf goes the wait is over.
- A boot of the leaf and a new bgpd change nothing of it.
- That the leaves share the VLANs ends the wait at once, but only while a bgpd says so: what
  one said that is gone does not count.
- With link-hold admin-down the link is down behind 10 s of silence, as the operator wants
  it, and the leaf is announced then. With none all is as without the setting.
- A single-active segment does not wait.
"""

import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
import late_host as host
from lib import system_config, topotest
from lib.evpn_segment import link_hold_ok
from lib.topogen import get_topogen
from port_active import (
    MEMBER,
    configured,
    forwards,
    lab,
    signalled,
    start_daemons,
    within,
    zebra_es,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

RATE = "fast"
# at a plain return LACP needs less than that to give the server its new link
DARK = 2000
# a bond of Linux that heard nobody for 3 s speaks each 30 s
SPEAKS = 60
# longer than any time that something waits for an answer in LACP
SILENCE = 25


@pytest.fixture(scope="module", autouse=True)
def tgen(request):
    made = lab(request.module.__name__, "lacp", rate=RATE)
    yield made
    made.stop_topology()


@pytest.fixture(autouse=True)
def back():
    "leaf1 serves in front of the case, and what the case has changed goes back."
    host.in_order()
    yield
    host.as_ever()
    link_hold_ok(get_topogen().gears["leaf1"], None)
    get_topogen().net["hm"].cmd("ip link set %s up" % MEMBER["leaf2"])
    host.link_comes()
    for daemon in ("zebra", "bgpd"):
        if not signalled("leaf1", daemon, signal.SIGCONT):
            start_daemons("leaf1", daemon)
    for leaf in MEMBER:
        configured(leaf)


def late(kind, seconds):
    if kind == "updelay":
        host.updelay(seconds * 1000)
    elif kind == "lost":
        host.lacp_lost(True)
    else:
        host.in_the_bond(False)


@pytest.mark.parametrize(
    "kind, seconds", (("updelay", 8), ("lost", 5), ("outside of the bond", 10))
)
def test_the_server_is_late(kind, seconds, record_property):
    host.link_goes()
    late(kind, seconds)
    host.gone()
    with host.Watch() as watch:
        host.link_comes()
        within(3, host.waits, "leaf1 waits")
        host.goes_on_waiting(seconds - 4)
        if kind != "updelay":
            host.as_ever()
        within(SPEAKS, lambda: host.serves_the_host("leaf1"), "leaf1 serves")
        topotest.sleep(2, "what comes behind it")
    host.check(watch, record_property, "%s %d s" % (kind, seconds), DARK)


def test_the_leaf_boots_beside_a_late_server(record_property):
    host.node_ends()
    host.lacp_lost(True)
    host.gone()
    with host.Watch() as watch:
        host.node_boots(RATE)
        within(60, host.waits, "leaf1 waits")
        host.goes_on_waiting(5)
        host.lacp_lost(False)
        within(SPEAKS, lambda: host.serves_the_host("leaf1"), "leaf1 serves")
        topotest.sleep(2, "what comes behind it")
    host.check(watch, record_property, "boot beside a late server", DARK)


def waits_for_a_silent_server():
    host.link_goes()
    host.lacp_lost(True)
    host.gone()
    host.link_comes()
    within(3, host.waits, "leaf1 waits")


def test_there_is_no_limit_in_time_but_the_other_leaf():
    waits_for_a_silent_server()
    said = get_topogen().gears["leaf1"].vtysh_cmd("show evpn es detail")
    assert "do not hear each other" in said, said
    host.goes_on_waiting(SILENCE)
    get_topogen().net["hm"].cmd_raises("ip link set %s down" % MEMBER["leaf2"])
    within(15, lambda: host.serves("leaf1"), "leaf1 serves, nobody else does")
    assert not zebra_es("leaf1").get("waitsForLacp"), zebra_es("leaf1")


def test_the_leaf_hears_the_server_and_not_the_other_way():
    host.link_goes()
    host.lacp_lost(True, hooks=("ingress",))
    host.gone()
    host.link_comes()

    def one_way():
        es = zebra_es("leaf1")
        return None if es.get("hostSpeaksLacp") and es.get("waitsForLacp") else es

    within(3, one_way, "leaf1 hears the server, and waits")
    within(3, host.waits, "leaf2 serves")
    host.goes_on_waiting(8)


def test_bgpd_is_new_while_the_leaf_waits():
    waits_for_a_silent_server()
    assert signalled("leaf1", "bgpd", signal.SIGKILL)
    start_daemons("leaf1", "bgpd")
    for second in range(SILENCE):
        wrong = host.serves_the_host("leaf2")
        assert wrong is None, "behind %d s: %s" % (second, wrong)
        assert host.link_is_up(), "the link is down behind %d s" % second
        topotest.sleep(1, "nobody answers leaf1")
    within(5, host.waits, "leaf1 waits")


def shares(leaf2_shares=True):
    "leaf2 does not say the port mode, or says it as ever."
    if leaf2_shares:
        configured("leaf2", mode="single-active", algorithm="modulo")
    else:
        configured("leaf2")


def port_shared(wanted):
    es = zebra_es("leaf1")
    return None if es.get("portShared") is wanted else es


def waits_without_a_word(kept):
    "kept: zebra has the word that the port is shared, and it is not for the link of now."
    es = zebra_es("leaf1")
    assert es.get("waitsForLacp") and "operUp" not in es.get("flags", []), es
    assert es.get("portShared") is False, es
    assert es.get("portSharedKept", False) is kept, es


def test_bgpd_has_said_nothing_of_the_new_link():
    "What it said in front of that does not count, and what it says then does."
    shares()
    within(30, lambda: port_shared(True), "the leaves share the port")
    assert signalled("leaf1", "bgpd", signal.SIGSTOP)
    try:
        host.link_goes()
        host.lacp_lost(True)
        topotest.sleep(1, "the link is away")
        host.link_comes()
        for _ in range(3):
            topotest.sleep(0.5, "bgpd stands")
            waits_without_a_word(kept=True)
    finally:
        signalled("leaf1", "bgpd", signal.SIGCONT)

    def is_up():
        es = zebra_es("leaf1")
        return None if es.get("portShared") and "operUp" in es.get("flags", []) else es

    within(5, is_up, "the leaves share the port again")


@pytest.mark.parametrize("graceful", (False, True))
def test_bgpd_ends_while_the_vlans_are_shared(graceful):
    host.graceful(graceful)
    try:
        host.in_order()
        shares()
        within(30, lambda: port_shared(True), "the leaves share the port")
        assert signalled("leaf1", "bgpd", signal.SIGKILL)
        if not graceful:
            within(10, lambda: port_shared(False), "nobody says that it is shared")
        host.link_goes()
        host.lacp_lost(True)
        shares(False)
        topotest.sleep(3, "the link is away")
        host.link_comes()
        topotest.sleep(1, "the leaf sees its link")
        for _ in range(5):
            waits_without_a_word(kept=graceful)
            topotest.sleep(1, "no bgpd runs beside zebra")
        start_daemons("leaf1", "bgpd")
        for second in range(SILENCE):
            assert not forwards("leaf1"), "it serves behind %d s" % second
            topotest.sleep(1, "nobody answers leaf1")
        within(60, host.waits, "leaf1 waits, and leaf2 serves")
    finally:
        host.graceful(False)


def seconds_behind_the_word():
    "How long behind the last word of bgpd the port has counted as up, by the log of zebra."
    word, behind = 0, None
    path = os.path.join(get_topogen().gears["leaf1"].gearlogdir, "zebra.log")
    with open(path, encoding="utf-8", errors="replace") as log:
        for line in log:
            if "bgpd says" not in line and "state changed to up" not in line:
                continue
            hours, minutes, seconds = line.split()[1].split(":")
            at = int(hours) * 3600 + int(minutes) * 60 + float(seconds)
            if "bgpd says" in line:
                word = at
            else:
                behind = at - word
    return behind


def test_the_wait_ends_with_the_word_that_the_vlans_are_shared(record_property):
    "Not with the next look at LACP, which is up to 1 s later by then."
    precision = system_config.logging("timestamp-precision", 6)
    system_config.commit(get_topogen().gears["leaf1"], [precision])
    host.lacp_lost(True)
    behind = []
    for _ in range(3):
        host.link_goes()
        host.gone()
        host.link_comes()
        within(3, host.waits, "leaf1 waits")
        host.goes_on_waiting(12)
        shares()

        def is_up():
            es = zebra_es("leaf1")
            return None if "operUp" in es.get("flags", []) else es

        within(10, is_up, "the port counts as up")
        behind.append(seconds_behind_the_word())
        shares(False)
        within(30, lambda: port_shared(False), "one leaf serves the port")
    record_property("behind the word", str(behind))
    topotest.logger.info("MEASURED behind the word: %s s", behind)
    assert max(behind) < 0.1, behind


def test_link_hold_none():
    link_hold_ok(get_topogen().gears["leaf1"], "none")
    waits_for_a_silent_server()
    host.goes_on_waiting(SILENCE)


def test_link_hold_admin_down():
    link_hold_ok(get_topogen().gears["leaf1"], "admin-down")
    waits_for_a_silent_server()
    within(12, lambda: "up" if host.link_is_up() else None, "the link goes down")
    es = zebra_es("leaf1")
    assert es.get("canServe") and not es.get("waitsForLacp"), es
    # it is elected as a node that nobody has heard: the link is not down for good
    within(15, lambda: host.serves("leaf1"), "leaf1 serves")
    for _ in range(SILENCE):
        assert host.serves("leaf1") is None, host.serves("leaf1")
        topotest.sleep(1, "leaf1 keeps the role")


def test_a_single_active_segment_does_not_wait():
    for leaf in MEMBER:
        configured(leaf, mode="single-active")
    host.link_goes()
    host.lacp_lost(True)
    topotest.sleep(3, "the link is away")
    host.link_comes()

    def is_up():
        es = zebra_es("leaf1")
        assert not es.get("waitsForLacp"), es
        return None if "operUp" in es.get("flags", []) else es

    within(3, is_up, "the port counts as up")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
