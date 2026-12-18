#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The plain transport rows of the model's neighbors: remote-port,
connected-check, ip-transparent, tcp-mss, bind-interface, delay-open and
advertisement-interval, each by its setter pair where its value changes.

r2 listens on port 1179 only (bgpd -p 1179) and is passive, so
every session is one r1 opens, to the port it resolves.

- remote-port: G's 1179 brings the session up, r2 sees its local port
  1179. A new port under the set one keeps the running session (bgpd uses
  the port at the next connection). Removing G's port tells r2 once
  (the port flag resets) and r1 goes to 179, where nobody listens; G's
  port again brings it up.
- connected-check false at the neighbor tells r2 once; the same value
  from G instead tells nothing; true again tells once.
- ip-transparent with a source: each change tells r2 once.
- tcp-mss: no session action; the next connection carries it, r2's
  socket syncs to at most 500.
- delay-open, advertisement-interval and bind-interface: no session
  action. delay-open and advertisement-interval are read in what r1's
  session runs with (show bgp neighbors: the timers in use), which is no
  observation at r2: neither changes what r2 receives in a way it shows.
"""

import os
import sys

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    backend,
    commit,
    established,
    loads_ok,
    neighbor,
    not_established,
    notifications,
    remove,
    session,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PORT = 1179
NEIGHBOR = "/neighbor[address='%s']" % R2
GROUP = "/group[name='G']"
CONFIG_CHANGE = "Cease/Other Configuration Change"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 (bgpd --model) and r2 (bgpd --model on port 1179) on one switch."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(extra_daemons=[("bgpd", "--model -p %d" % PORT)])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def told_once(r2, notes):
    "A check: r2 received notes + 1 NOTIFICATIONs, the last a configuration change."

    def check():
        if notifications(r2, R1) != notes + 1:
            return "r2 received %s NOTIFICATIONs, %s before" % (
                notifications(r2, R1),
                notes,
            )
        reason = neighbor(r2, R1).get("lastNotificationReason")
        return None if reason == CONFIG_CHANGE else "r2 was told %s" % reason

    return check


def reset_once(r1, r2, data=None, path=None):
    """Commit data (or remove path) at r1: r2 is told once and comes up
    again."""
    notes = notifications(r2, R1)
    if data is not None:
        commit(r1, data)
    else:
        remove(r1, path)
    wait_for(told_once(r2, notes), "r2 was not told once")
    wait_for(established(r2, R1), "r2 did not come up again")


def untouched(r1, r2, data=None, path=None):
    "Commit data (or remove path) at r1: r2's session stays."
    before = session(r2, R1)
    if data is not None:
        commit(r1, data)
    else:
        remove(r1, path)
    wait_for(stays_up(r2, R1, before), "r2's session was touched")


def own(**leaves):
    "The data of r2's neighbor entry with leaves."
    entry = {"address": R2}
    entry.update(leaves)
    return {"neighbor": [entry]}


def group(**leaves):
    "The data of G with leaves."
    entry = {"name": "G"}
    entry.update(leaves)
    return {"group": [entry]}


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_group_port_reaches_r2(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(
        r2,
        {
            "autonomous-system": 65002,
            "ebgp-requires-policy": False,
            "neighbor": [
                {"address": R1, "remote-as": 65001, "transport": {"passive-mode": True}}
            ],
        },
    )
    tree = dict(INSTANCE)
    tree["group"] = [
        {
            "name": "G",
            "remote-as": "external",
            "timers": {"connect-retry": 1},
            "transport": {"remote-port": PORT},
        }
    ]
    tree["neighbor"] = [{"address": R2, "group": "G"}]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 was never reached on its port")
    assert neighbor(r2, R1).get("portLocal") == PORT, neighbor(r2, R1)


def test_a_new_port_keeps_the_running_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    untouched(r1, r2, own(transport={"remote-port": 2179}))
    untouched(r1, r2, path=NEIGHBOR + "/transport/remote-port")


def test_without_a_port_r1_goes_to_179(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    notes = notifications(r2, R1)
    remove(r1, GROUP + "/transport/remote-port")
    wait_for(told_once(r2, notes), "removing the port did not tell r2 once")
    wait_for(not_established(r2, R1), "r2 is up without the port")
    commit(r1, group(transport={"remote-port": PORT}))
    wait_for(established(r2, R1), "G's port did not bring the session back")


def test_connected_check(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    reset_once(r1, r2, own(**{"connected-check": False}))
    assert neighbor(r1, R2).get("disableConnectedCheck") is True, neighbor(r1, R2)
    untouched(r1, r2, group(**{"connected-check": False}))
    untouched(r1, r2, path=NEIGHBOR + "/connected-check")
    reset_once(r1, r2, path=GROUP + "/connected-check")
    assert neighbor(r1, R2).get("disableConnectedCheck") is False, neighbor(r1, R2)


def test_ip_transparent_with_a_source(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    reset_once(r1, r2, own(transport={"source-address": R1}))
    reset_once(r1, r2, own(transport={"ip-transparent": True}))
    reset_once(r1, r2, path=NEIGHBOR + "/transport/ip-transparent")
    reset_once(r1, r2, path=NEIGHBOR + "/transport/source-address")


def mss_synced(r2, low, high):
    "A check: r2's socket to r1 synced a TCP MSS from low to high."

    def check():
        got = neighbor(r2, R1).get("bgpTcpMssSynced", 0)
        return None if low <= got <= high else "r2 synced an MSS of %s" % got

    return check


def test_tcp_mss_at_the_next_connection(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    untouched(r1, r2, own(transport={"tcp-mss": 500}))
    r1.vtysh_cmd("clear bgp %s" % R2)
    wait_for(established(r2, R1), "r2 did not come back")
    wait_for(mss_synced(r2, 1, 500), "r2 did not take r1's MSS")
    untouched(r1, r2, path=NEIGHBOR + "/transport/tcp-mss")
    r1.vtysh_cmd("clear bgp %s" % R2)
    wait_for(established(r2, R1), "r2 did not come back")
    wait_for(mss_synced(r2, 501, 65535), "r2 kept r1's MSS of 500")


def test_bind_interface(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    untouched(r1, r2, own(transport={"bind-interface": "r1-eth0"}))
    r1.vtysh_cmd("clear bgp %s" % R2)
    wait_for(established(r2, R1), "r2 was not reached from r1-eth0")
    untouched(r1, r2, path=NEIGHBOR + "/transport/bind-interface")


def timer_in_use(r1, name, msecs):
    "A check: r1's session to r2 runs with the timer name at msecs (None: none)."

    def check():
        got = neighbor(r1, R2).get(name)
        return None if got == msecs else "r1 runs %s %s, not %s" % (name, got, msecs)

    return check


def test_delay_open_and_advertisement_interval(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    untouched(r1, r2, own(timers={"delay-open": 5}))
    wait_for(timer_in_use(r1, "bgpTimerDelayOpenTimeMsecs", 5000), "no delay-open")
    untouched(r1, r2, path=NEIGHBOR + "/timers/delay-open")
    wait_for(timer_in_use(r1, "bgpTimerDelayOpenTimeMsecs", None), "delay-open stayed")
    advertise = "minBtwnAdvertisementRunsTimerMsecs"
    untouched(r1, r2, group(timers={"advertisement-interval": 7}))
    wait_for(timer_in_use(r1, advertise, 7000), "G's interval is not in use")
    untouched(r1, r2, own(timers={"advertisement-interval": 2}))
    wait_for(timer_in_use(r1, advertise, 2000), "the neighbor's interval is not in use")
    untouched(r1, r2, path=NEIGHBOR + "/timers/advertisement-interval")
    wait_for(timer_in_use(r1, advertise, 7000), "G's interval did not come back")
    untouched(r1, r2, path=GROUP + "/timers/advertisement-interval")
    wait_for(timer_in_use(r1, advertise, 0), "the interval stayed")
