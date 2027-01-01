#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What mgmtd says of a backend that is down, or up without its configuration:
`show mgmt backend-adapter down`, and the lines of its adapter in `show
mgmt backend-adapter all`, as text and as JSON.

- a daemon that had its configuration and stopped: it ran until then,
- bgpd that refuses its configuration and ends: refused, with bgpd's reason,
  until a bgpd has its configuration,
- a daemon that goes while mgmtd holds its configuration back, while it
  checks it and while it applies it: which of the three it was,
- a backend whose connection mgmtd closes for what it sent: dropped, and why,
- clients that mgmtd turns away when they subscribe are no backends: however
  many they are, the next backend is shown,
- a daemon that never connected is in neither show, and the show says that
  mgmtd knows nothing of such a one.

Each time the daemon has its configuration again nothing of it is left.
"""

import os
import re

import pytest
from lib.fe_session import NativeSession
from lib.mgmt_apply_order import HOLD, apply_state, held, hook, wait
from lib.mgmt_edit import edit_ok
from lib.static_sids import has_sid
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))
RAW_CLIENT = os.path.join(CWD, "../lib/be_raw_client.py")

SID = "fcbb:bbbb:1:fe70::/64"
SHOW = "show mgmt backend-adapter "
HOLD_VALIDATE = "mgmt backend test hold-validate"
TIME = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4}"

# a bgpd without -M snmp cannot be an AgentX subagent
BGP = "/frr-bgp:bgp"
AGENTX = BGP + "/all-instances/snmp/agentx"
AGENTX_SET = {"frr-bgp:bgp": {"all-instances": {"snmp": {"agentx": True}}}}
AGENTX_WHY = "bgpd was started without the snmp module (-M snmp)"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        daemons=["zebra", "staticd", ("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def r1(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def shown_down(router):
    "The backends that are down, by name, of the JSON."
    shown = router.vtysh_cmd(SHOW + "down json", isjson=True)
    assert re.fullmatch(TIME, shown["mgmtdStartTime"]), shown
    down = {entry["name"]: entry for entry in shown["down"]}
    assert len(down) == len(shown["down"]), shown
    return down


def adapter(router, name):
    "The adapter of name in the JSON of all, None without one."
    shown = router.vtysh_cmd(SHOW + "all json", isjson=True)
    return next((a for a in shown["adapters"] if a["name"] == name), None)


def is_down(router, name):
    "A check for wait(): mgmtd shows name as down (None)."
    down = shown_down(router)
    return None if name in down else "%s is not down: %s" % (name, down)


def section(router, which, head, name):
    "The lines of the text of a show that belong to name, {label: value}."
    text = router.vtysh_cmd(SHOW + which)
    lines, inside = {}, False
    for line in text.splitlines():
        label, _, value = line.partition(":")
        if label.strip() in ("Client", "Backend", "Total"):
            inside = label.strip() == head and value.strip() == name
        elif inside:
            lines[label.strip()] = value.strip()
    return lines


def configured(router, name):
    "A check for wait(): name has its configuration, and nothing is left to show (None)."
    state = adapter(router, name)
    if not state or state["initialConfig"] != "sent":
        return "%s has no configuration: %s" % (name, state)
    assert not [key for key in state if key.startswith("last")], state
    lines = section(router, "all", "Client", name)
    assert lines and not [key for key in lines if key.startswith("Last")], lines
    assert name not in shown_down(router)
    assert name not in router.vtysh_cmd(SHOW + "down")
    return None


def start(router, name):
    error = router.net.startRouterDaemons([name], replay_config=False)
    assert error == "", "starting %s: %s" % (name, error)


def connected(router, name):
    "A check for wait(): the process name has its connection to mgmtd (None)."
    state = apply_state(router, name)
    return None if state.get("connected") else "%s: %s" % (name, state)


def down_is(router, name, end, words, reason=None, ran=True):
    "What both forms of the show say of name, which is down."
    entry = shown_down(router)[name]
    assert entry["lastEnd"] == end, entry
    assert words in entry["lastEndText"], entry
    if reason:
        assert reason in entry["lastEndReason"], entry
    else:
        assert "lastEndReason" not in entry, entry
    for key in ("lastConnectTime", "lastEndTime"):
        assert re.fullmatch(TIME, entry[key]), entry
    assert ("lastRanTime" in entry) == ran, entry

    lines = section(router, "down", "Backend", name)
    assert lines["Last-Connect"] == entry["lastConnectTime"], (lines, entry)
    assert lines["Last-Ran"] == (
        entry["lastRanTime"] if ran else "not since mgmtd started"
    ), (lines, entry)
    assert lines["Last-End"].startswith(entry["lastEndTime"] + ": "), (lines, entry)
    assert words in lines["Last-End"], lines
    if reason:
        assert reason in lines["Last-End"], lines

    # all lists the connected ones alone, and says where the others are
    text = router.vtysh_cmd(SHOW + "all")
    assert not re.search(r"Client:\s+%s\s*$" % name, text, re.M), text
    assert "Down: 1, see show mgmt backend-adapter down" in text, text
    shown = router.vtysh_cmd(SHOW + "all json", isjson=True)
    assert shown["downCount"] == 1, shown


def test_all_up(r1):
    "Nobody is down. ospfd never ran: mgmtd says that it knows nothing of it."
    for name in ("zebra", "staticd", "bgpd"):
        wait(lambda n=name: configured(r1, n), "%s at the start" % name)
    assert shown_down(r1) == {}
    assert "Down:" not in r1.vtysh_cmd(SHOW + "all")
    text = r1.vtysh_cmd(SHOW + "down")
    assert re.search(r"Total: 0$", text, re.M), text
    assert re.search(
        "neither here nor in show mgmt backend-adapter all was no backend of this "
        "mgmtd, which started at %s: its own log tells why" % TIME,
        text,
    ), text
    assert "ospfd" not in text


def test_stopped(r1):
    "staticd had its configuration and stops, then it is started again."
    r1.net.killRouterDaemons(["staticd"])
    wait(lambda: is_down(r1, "staticd"), "staticd after its stop")
    down_is(r1, "staticd", "ran", "it ran with its configuration")
    start(r1, "staticd")
    wait(lambda: configured(r1, "staticd"), "staticd after its start")
    wait(lambda: None if has_sid(r1, SID) else "no SID", "staticd's configuration")


def test_refused(r1):
    """bgpd refuses its configuration and ends: the reason is there as long as
    it does not have a configuration, also while the next bgpd is connected and
    waits for it, and when that one ends before mgmtd sent it."""
    r1.net.killRouterDaemons(["bgpd"])
    wait(lambda: is_down(r1, "bgpd"), "bgpd after its stop")
    down_is(r1, "bgpd", "ran", "it ran with its configuration")
    edit_ok(r1, "merge", BGP, AGENTX_SET)
    refused = ("refused", "it refused its configuration", AGENTX_WHY)
    barrier = None
    try:
        # bgpd ends before the start has seen all of it
        with pytest.raises(AssertionError, match="bgpd"):
            start(r1, "bgpd")
        down_is(r1, "bgpd", *refused)
        before = shown_down(r1)["bgpd"]

        barrier = NativeSession(r1, "barrier-refused")
        barrier.ok(barrier.lock("running", "legacy"), "lock", "lock running")
        start(r1, "bgpd")
        wait(lambda: connected(r1, "bgpd"), "the connection of the next bgpd")
        state = adapter(r1, "bgpd")
        assert state["initialConfig"] == "sending", state
        assert state["lastEnd"] == "refused", state
        assert AGENTX_WHY in state["lastEndReason"], state
        lines = section(r1, "all", "Client", "bgpd")
        assert AGENTX_WHY in lines["Last-End"] and lines["Last-Ran"], lines
        assert "bgpd" not in shown_down(r1)

        r1.net.killRouterDaemons(["bgpd"])
        wait(lambda: is_down(r1, "bgpd"), "the next bgpd after its stop")
        down_is(r1, "bgpd", *refused)
        # all of it is of the bgpd that refused, its times too
        assert shown_down(r1)["bgpd"] == before
        barrier.close()
    finally:
        if barrier:
            barrier.stop()
        edit_ok(r1, "remove", AGENTX)
    start(r1, "bgpd")
    wait(lambda: configured(r1, "bgpd"), "bgpd with a configuration it takes")


@pytest.mark.parametrize(
    "hold,end,words",
    [
        (None, "closed-before-configuration", "before mgmtd sent its configuration"),
        (
            HOLD_VALIDATE,
            "closed-while-validating",
            "while it checked its configuration",
        ),
        (HOLD, "closed-while-applying", "while it applied its configuration"),
    ],
    ids=["waiting", "validating", "applying"],
)
def test_gone_on_the_way(r1, hold, end, words):
    """staticd goes before it has its first configuration. A session that
    locks running keeps mgmtd from sending it until the hold is set."""
    barrier = NativeSession(r1, "barrier")
    try:
        barrier.ok(barrier.lock("running", "legacy"), "lock", "lock running")
        r1.net.killRouterDaemons(["staticd"])
        wait(lambda: is_down(r1, "staticd"), "staticd after its stop")
        start(r1, "staticd")
        wait(lambda: connected(r1, "staticd"), "staticd's connection")
        if hold:
            hook(r1, "staticd", hold)
            barrier.close()
            if hold == HOLD:
                wait(lambda: held(r1, "staticd"), "the apply is not held")
            else:
                wait(
                    lambda: None
                    if apply_state(r1, "staticd").get("validateHeld")
                    else "not held",
                    "the validation is not held",
                )
        r1.net.killRouterDaemons(["staticd"])
        wait(lambda: is_down(r1, "staticd"), "staticd after it went")
        down_is(r1, "staticd", end, words)
    finally:
        barrier.stop()
        if "staticd" in r1.daemons_not_running():
            start(r1, "staticd")
    wait(lambda: configured(r1, "staticd"), "staticd after its start")
    wait(lambda: None if has_sid(r1, SID) else "no SID", "staticd's configuration")


def raw_client(router, args):
    "Run the backend client that sends what it is told."
    out = router.cmd_raises("python3 %s %s" % (RAW_CLIENT, args))
    assert "SENT" in out, out


def test_dropped(r1):
    "mgmtd closes a connection for a message that no backend sends."
    raw_client(r1, "--name raw-dropped --txn-reply")
    wait(lambda: is_down(r1, "raw-dropped"), "the client that was dropped")
    entry = shown_down(r1)["raw-dropped"]
    assert entry["lastEnd"] == "dropped", entry
    assert entry["lastEndReason"] == "it sent a message that mgmtd never asks for"


def test_turned_away(r1):
    "More clients without a module than there are client ids, then a backend."
    raw_client(r1, "--name raw-away --no-modules 70")
    assert not [name for name in shown_down(r1) if name.startswith("raw-away")]
    raw_client(r1, "--name raw-later")
    wait(lambda: is_down(r1, "raw-later"), "the backend behind them")


if __name__ == "__main__":
    pytest.main(["-s", __file__])
