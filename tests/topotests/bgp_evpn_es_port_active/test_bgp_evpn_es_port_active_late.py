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
- A boot of the leaf, a new zebra and a new bgpd change nothing of it.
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
from lib import topotest
from lib.evpn_segment import link_hold_ok
from lib.topogen import get_topogen
from port_active import (
    MEMBER,
    configured,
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


@pytest.mark.parametrize("daemon", ("zebra", "bgpd"))
def test_a_daemon_is_new_while_the_leaf_waits(daemon):
    waits_for_a_silent_server()
    assert signalled("leaf1", daemon, signal.SIGKILL)
    start_daemons("leaf1", daemon)
    for second in range(SILENCE):
        wrong = host.serves_the_host("leaf2")
        assert wrong is None, "behind %d s: %s" % (second, wrong)
        assert host.link_is_up(), "the link is down behind %d s" % second
        topotest.sleep(1, "nobody answers leaf1")
    within(5, host.waits, "leaf1 waits")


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
