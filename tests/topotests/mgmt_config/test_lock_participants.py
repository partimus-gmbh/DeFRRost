#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A commit with two backends, and commits against the first configuration
of backends, in both directions.

One commit reaches zebra and staticd: a native edit of the root with a
description of r1-eth0 (zebra's) and a static SID (staticd's), committed
at once. The test hooks of the backends (`mgmt backend test hold-validate`
and `hold-apply`, lib/mgmt_be_client.c) keep it where the test wants.

- staticd goes while zebra and staticd both keep the apply: the commit
  waits for zebra, and ends with zebra's apply. running takes it, the
  answer notes that staticd went, staticd gets it when it starts again.
- staticd validated, zebra still keeps the validation, staticd goes: the
  commit does not fail. It applies with zebra once zebra validated.
- zebra and staticd both apply their first configuration (two readers of
  running). staticd ends, zebra still applies: a validate-only commit and
  a committing edit are refused as busy, naming the first configuration.
  Once zebra ended, the validation succeeds.
- A validate-only commit is held in staticd's validation, zebra starts
  meanwhile: its first configuration waits until the commit ended.
- staticd goes before it validated: the client gets a refusal that names
  it, be it an edit with its commit, a commit or a validation of the
  candidate, or a commit in the MD-CLI. running is as before, the candidate
  too after an edit with its commit, and keeps what was staged for the
  others. No lock and no transaction is left, and the next edit works
  while staticd is away and reaches it when it starts.
- staticd is connected again before mgmtd saw its old connection close:
  the commit ends as above, the new connection has no part in it.

The commit timer of mgmtd (600 s) is out of reach of a test.
"""

import copy
import json
import os
import re
import signal
import subprocess

import pytest
from lib.fe_session import NativeSession, transactions
from lib.mgmt_apply_order import HOLD, RELEASE, apply_state, held, hook, wait
from lib.mgmt_edit import config_subscribers, datastore, edit_ok
from lib.static_sids import has_sid, sid_text, sids_text
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

HOLD_VALIDATE = "mgmt backend test hold-validate"
RELEASE_VALIDATE = "mgmt backend test release-validate"
BASE = "fcbb:bbbb:1:fe60::/64"
ROUTING = "/frr-routing:routing"
INTERFACES = "/frr-interface:lib"
SYSTEM = "/frr-system:system"
LOST_APPLYING = "STATICD: went away before it applied the changes"
LOST_VALIDATING = "staticd went away before it validated the changes"
INIT_BUSY = "held by mgmtd for the initial configuration of a backend"
INIT_RETRY = "Unable to lock DS:running for init config of BE client '%s'"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    tgen.start_router()
    r1.vtysh_cmd("configure terminal\n" + sid_text(BASE))
    wait(lambda: None if BASE in routing(r1) else "no %s" % BASE, "the base SID")
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def routing(node, name="running"):
    return json.dumps(datastore(node, name, ROUTING))


def description(node, name="running"):
    "The description of r1-eth0 in datastore name, None without one."
    data = datastore(node, name, INTERFACES)
    for interface in data.get("frr-interface:lib", {}).get("interface", []):
        if interface["name"] == "r1-eth0":
            return interface.get("description")
    return None


def sid_data(node, prefix):
    "The routing tree of running with only the base SID renamed to prefix."
    tree = datastore(node, "running", ROUTING)
    proto = tree["frr-routing:routing"]["control-plane-protocols"][
        "control-plane-protocol"
    ][0]
    sids = proto["frr-staticd:staticd"]["segment-routing"]["srv6"]["static-sids"]
    entry = copy.deepcopy([e for e in sids["sid"] if e["sid"] == BASE][0])
    entry["sid"] = prefix
    sids["sid"] = [entry]
    return tree


def both_backends(node, prefix, text):
    "Data of one commit for zebra (the description text) and staticd (the SID)."
    data = sid_data(node, prefix)
    data["frr-interface:lib"] = {
        "interface": [{"name": "r1-eth0", "description": text}]
    }
    subscribers = config_subscribers(node)
    for root, daemon in ((INTERFACES, "zebra"), (ROUTING, "staticd")):
        assert any(
            daemon in names
            for xpath, names in subscribers.items()
            if xpath.startswith(root)
        ), "%s gets nothing of %s: %s" % (daemon, root, subscribers)
    return data


def kept(node, daemon, what):
    "A check for wait(): daemon keeps what (apply or validate)."
    state = apply_state(node, daemon)
    key = "held" if what == "apply" else "validateHeld"
    return None if state.get(key) else "%s keeps no %s: %s" % (daemon, what, state)


def mgmtd_log(node):
    with open(os.path.join(node.gearlogdir, "mgmtd.log"), "rb") as log:
        return log.read().decode("utf-8", "replace")


def adapter_gone(node, daemon):
    "A check for wait(): mgmtd has no backend adapter of daemon (None)."
    out = node.vtysh_cmd("show mgmt backend-adapter all")
    if re.search(r"Client:\s+%s\s*$" % daemon, out, re.M):
        return "%s still has an adapter" % daemon
    return None


def start(node, daemons):
    "Start daemons again, without their configuration: mgmtd sends it."
    error = node.net.startRouterDaemons(daemons, replay_config=False)
    assert error == "", "starting %s: %s" % (daemons, error)

    def connected():
        states = {d: apply_state(node, d) for d in daemons}
        missing = [d for d, s in states.items() if not s.get("connected")]
        return "not connected: %s" % states if missing else None

    wait(connected, "%s after the start" % daemons)


def first_config(node, daemon):
    "A check for wait(): daemon has its first configuration (None)."
    state = apply_state(node, daemon)
    if state.get("connected") and state.get("initialConfig"):
        return None
    return "%s has no first configuration: %s" % (daemon, state)


def release_all(node):
    "Every hold of zebra and staticd released, the daemons that run. For a finally block."
    for daemon in ("zebra", "staticd"):
        if daemon in node.daemons_not_running():
            continue
        for command in (RELEASE, RELEASE_VALIDATE):
            node.net.cmd_status("vtysh -d %s -c '%s'" % (daemon, command), warn=False)


def back_to_base(node, prefixes):
    "No transaction, the SIDs and the description of the test gone."
    wait(
        lambda: None if transactions(node) == 0 else "a transaction runs",
        "a commit outlived the test",
    )
    lines = ["configure terminal", "interface r1-eth0", "no description", "exit"]
    node.vtysh_cmd("\n".join(lines) + "\n" + sids_text(prefixes, no=True))
    assert description(node) is None
    for prefix in prefixes:
        assert prefix not in routing(node)


def staticd_sid(node, prefix):
    "A check for wait(): staticd runs the static SID prefix (None)."
    return None if has_sid(node, prefix) else "staticd has no %s" % prefix


def test_loss_in_apply_waits_for_the_other_backend(tgen):
    """zebra and staticd keep the apply of one commit, staticd goes: the
    commit is not answered until zebra applied, then running takes it and
    the answer notes that staticd went."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe61::/64"
    session = NativeSession(r1, "two-backends")
    try:
        for daemon in ("zebra", "staticd"):
            hook(r1, daemon, HOLD)
        req = session.edit(
            "merge", "/", both_backends(r1, prefix, "apply"), "running", commit=True
        )
        for daemon in ("zebra", "staticd"):
            wait(lambda d=daemon: held(r1, d), "the apply did not reach " + daemon)
        r1.net.killRouterDaemons(["staticd"])
        wait(lambda: adapter_gone(r1, "staticd"), "mgmtd kept staticd")
        assert (
            session.answer(req) is None
        ), "the commit ended while zebra still keeps its apply: %s" % session.answer(
            req
        )
        assert transactions(r1) == 1
        hook(r1, "zebra", RELEASE)
        answer = session.ok(req, "edit", "the commit after zebra applied")
        assert answer["changed"] and LOST_APPLYING in answer["text"], answer
        assert prefix in routing(r1) and description(r1) == "apply"
        session.close()
        start(r1, ["staticd"])
        wait(lambda: first_config(r1, "staticd"), "staticd's first configuration")
        wait(lambda: staticd_sid(r1, prefix), "staticd's SID after its start")
    finally:
        session.stop()
        if "staticd" in r1.daemons_not_running():
            start(r1, ["staticd"])
        release_all(r1)
        back_to_base(r1, [prefix])


def test_validated_backend_lost_while_other_validates(tgen):
    """staticd validated the commit, zebra keeps its validation, staticd
    goes: the commit goes on, and applies with zebra once zebra validated."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe62::/64"
    session = NativeSession(r1, "validated-lost")
    r1.vtysh_cmd("debug mgmt transaction")
    offset = len(mgmtd_log(r1))
    try:
        hook(r1, "zebra", HOLD_VALIDATE)
        req = session.edit(
            "merge",
            "/",
            both_backends(r1, prefix, "validated"),
            "running",
            commit=True,
        )
        wait(lambda: kept(r1, "zebra", "validate"), "zebra keeps no validation")
        wait(
            lambda: None
            if "CFG_REPLY from 'staticd'" in mgmtd_log(r1)[offset:]
            else "no reply of staticd",
            "staticd did not validate",
        )
        r1.net.killRouterDaemons(["staticd"])
        wait(lambda: adapter_gone(r1, "staticd"), "mgmtd kept staticd")
        assert (
            session.answer(req) is None
        ), "the commit ended when a backend that validated went: %s" % session.answer(
            req
        )
        hook(r1, "zebra", RELEASE_VALIDATE)
        answer = session.ok(req, "edit", "the commit after zebra validated")
        assert answer["changed"], answer
        assert prefix in routing(r1) and description(r1) == "validated"
        session.close()
        start(r1, ["staticd"])
        wait(lambda: first_config(r1, "staticd"), "staticd's first configuration")
        wait(lambda: staticd_sid(r1, prefix), "staticd's SID after its start")
    finally:
        r1.vtysh_cmd("no debug mgmt transaction")
        session.stop()
        if "staticd" in r1.daemons_not_running():
            start(r1, ["staticd"])
        release_all(r1)
        back_to_base(r1, [prefix])


def validate_answer(node, prefix):
    """A native session locks the legacy candidate, stages the SID and
    validates it, then takes it out again: mgmtd's answer to the
    validation."""
    session = NativeSession(node, "validate")
    try:
        session.ok(session.lock("candidate", "legacy"), "lock", "lock the candidate")
        staged = session.edit("merge", ROUTING, sid_data(node, prefix))
        session.ok(staged, "edit", "stage the SID")
        answer = session.wait_answer(session.commit("validate"), "the validation")
        session.ok(
            session.edit("remove", sid_xpath(node, prefix)),
            "edit",
            "take the SID out of the candidate",
        )
        session.close()
    finally:
        session.stop()
    return answer


def sid_xpath(node, prefix):
    tree = datastore(node, "running", ROUTING)
    proto = tree["frr-routing:routing"]["control-plane-protocols"][
        "control-plane-protocol"
    ][0]
    return (
        "%s/control-plane-protocols/control-plane-protocol"
        "[type='%s'][name='%s'][vrf='%s']/frr-staticd:staticd"
        "/segment-routing/srv6/static-sids/sid[sid='%s']"
        % (ROUTING, proto["type"], proto["name"], proto["vrf"], prefix)
    )


def committing_edit_answer(node, prefix):
    "A native edit of running that adds the SID, committed at once: the answer."
    session = NativeSession(node, "committing-edit")
    try:
        req = session.edit("merge", "/", sid_data(node, prefix), "running", True)
        answer = session.wait_answer(req, "the committing edit")
        session.close()
    finally:
        session.stop()
    return answer


def test_commits_refused_while_one_of_two_first_configs_runs(tgen):
    """zebra and staticd start again and keep the apply of their first
    configurations. staticd ends it: while zebra still applies, a
    validate-only commit and a committing edit are refused as busy with
    the first configuration. Once zebra ended, the validation succeeds."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe63::/64"
    barrier = NativeSession(r1, "barrier")
    try:
        barrier.ok(barrier.lock("running", "legacy"), "lock", "lock running")
        r1.net.killRouterDaemons(["staticd", "zebra"])
        start(r1, ["zebra", "staticd"])
        for daemon in ("zebra", "staticd"):
            hook(r1, daemon, HOLD)
        barrier.close()
        for daemon in ("zebra", "staticd"):
            wait(
                lambda d=daemon: held(r1, d), "%s keeps no first configuration" % daemon
            )
        hook(r1, "staticd", RELEASE)
        wait(lambda: first_config(r1, "staticd"), "staticd's first configuration")
        assert held(r1, "zebra") is None, "zebra ended its first configuration"

        answer = validate_answer(r1, prefix)
        assert answer["code"] == "error" and INIT_BUSY in answer["text"], answer
        answer = committing_edit_answer(r1, prefix)
        assert answer["code"] == "error" and INIT_BUSY in answer["text"], answer
        assert held(r1, "zebra") is None, "zebra lost its first configuration"
        assert prefix not in routing(r1)

        hook(r1, "zebra", RELEASE)
        wait(lambda: first_config(r1, "zebra"), "zebra's first configuration")
        answer = validate_answer(r1, prefix)
        assert answer["code"] == "commit", answer
        assert prefix not in routing(r1, "candidate")
    finally:
        barrier.stop()
        for daemon in ("zebra", "staticd"):
            if daemon in r1.daemons_not_running():
                start(r1, [daemon])
        release_all(r1)
        back_to_base(r1, [prefix])
    wait(lambda: staticd_sid(r1, BASE), "the base SID after the restarts")


def test_first_config_waits_for_validate_only_commit(tgen):
    """staticd keeps the validation of a validate-only commit, zebra starts
    again meanwhile: its first configuration waits (mgmtd retries it) and
    comes once the validation ended."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe64::/64"
    session = NativeSession(r1, "validate-held")
    try:
        session.ok(session.lock("candidate", "legacy"), "lock", "lock the candidate")
        staged = session.edit("merge", ROUTING, sid_data(r1, prefix))
        session.ok(staged, "edit", "stage the SID")
        hook(r1, "staticd", HOLD_VALIDATE)
        validation = session.commit("validate")
        wait(lambda: kept(r1, "staticd", "validate"), "staticd keeps no validation")

        r1.net.killRouterDaemons(["zebra"])
        offset = len(mgmtd_log(r1))
        start(r1, ["zebra"])
        wait(
            lambda: None
            if INIT_RETRY % "zebra" in mgmtd_log(r1)[offset:]
            else "no retry of zebra's first configuration",
            "zebra's first configuration did not wait",
        )
        assert first_config(r1, "zebra") is not None, "zebra got its first config"
        assert session.answer(validation) is None, "the validation ended early"

        hook(r1, "staticd", RELEASE_VALIDATE)
        session.ok(validation, "commit", "the validation after the release")
        wait(lambda: first_config(r1, "zebra"), "zebra's first configuration")
        session.ok(
            session.edit("remove", sid_xpath(r1, prefix)),
            "edit",
            "take the SID out of the candidate",
        )
        session.close()
    finally:
        session.stop()
        if "zebra" in r1.daemons_not_running():
            start(r1, ["zebra"])
        release_all(r1)
        back_to_base(r1, [prefix])
    wait(lambda: staticd_sid(r1, BASE), "the base SID after the restart")


def nothing_is_held(node):
    """No transaction runs, and a new session can lock the candidate and
    running of both engines at once."""
    wait(
        lambda: None if transactions(node) == 0 else "a transaction runs",
        "the commit left a transaction",
    )
    session = NativeSession(node, "locks")
    try:
        for name in ("candidate", "running"):
            for engine in ("legacy", "md"):
                session.ok(
                    session.lock(name, engine), "lock", "lock %s, %s" % (name, engine)
                )
        session.close()
    finally:
        session.stop()


def refused_for_staticd(session, req, why):
    "The answer to req is a refusal that names staticd."
    answer = session.wait_answer(req, why)
    assert answer["code"] == "error", answer
    assert LOST_VALIDATING in answer["text"], answer


def next_edit_works(node, session, prefix):
    """session commits the SID while staticd is away, staticd runs it after
    its start."""
    answer = session.ok(
        session.edit("merge", "/", sid_data(node, prefix), "running", True),
        "edit",
        "the next edit",
    )
    assert answer["changed"], answer
    assert prefix in routing(node)
    start(node, ["staticd"])
    wait(lambda: first_config(node, "staticd"), "staticd's first configuration")
    wait(lambda: staticd_sid(node, prefix), "staticd's SID after its start")


@pytest.mark.parametrize("action", ["edit", "apply", "validate"])
def test_client_after_a_lost_validation(tgen, action):
    """staticd goes before it validated an edit with its commit, or the
    commit or the validation of what the session staged."""
    r1 = tgen.gears["r1"]
    lost, later = "fcbb:bbbb:1:fe65::/64", "fcbb:bbbb:1:fe66::/64"
    running, candidate = routing(r1), routing(r1, "candidate")
    session = NativeSession(r1, "lost-" + action)
    try:
        if action != "edit":
            for name in ("candidate", "running"):
                session.ok(session.lock(name, "legacy"), "lock", "lock " + name)
            staged = session.edit("merge", ROUTING, sid_data(r1, lost))
            session.ok(staged, "edit", "stage the SID")
            candidate = routing(r1, "candidate")
            assert lost in candidate
        hook(r1, "staticd", HOLD_VALIDATE)
        if action == "edit":
            req = session.edit("merge", "/", sid_data(r1, lost), "running", True)
        else:
            req = session.commit(action)
        wait(lambda: kept(r1, "staticd", "validate"), "staticd keeps no validation")
        r1.net.killRouterDaemons(["staticd"])
        refused_for_staticd(session, req, action)
        assert routing(r1) == running
        assert routing(r1, "candidate") == candidate

        if action != "edit":
            # the candidate is still the session's: what it staged it can commit
            session.ok(session.commit("apply"), "commit", "the commit once more")
            assert lost in routing(r1)
            for name in ("running", "candidate"):
                session.ok(session.lock(name, "legacy", False), "lock", "unlock")
        nothing_is_held(r1)
        next_edit_works(r1, session, later)
        if action != "edit":
            wait(lambda: staticd_sid(r1, lost), "the SID of the commit")
        session.close()
    finally:
        session.stop()
        if "staticd" in r1.daemons_not_running():
            start(r1, ["staticd"])
        release_all(r1)
        back_to_base(r1, [lost, later])


def test_md_cli_after_a_lost_validation(tgen):
    """staticd goes before it validated a commit of the MD-CLI, of the
    logging that every backend takes: the operator reads that it went, and
    the next commit works."""
    r1 = tgen.gears["r1"]

    def data(value):
        return {"frr-system:system": {"logging": {"timestamp-precision": value}}}

    def precision(name):
        tree = datastore(r1, name, SYSTEM)
        return tree["frr-system:system"]["logging"]["timestamp-precision"]

    assert precision("running") == 6
    args = ["vtysh"]
    for line in (
        "/!md-cli",
        "edit-config exclusive",
        "edit merge %s %s" % (SYSTEM, json.dumps(data(3), separators=(",", ":"))),
        "commit",
    ):
        args += ["-c", line]
    hook(r1, "staticd", HOLD_VALIDATE)
    proc = r1.net.popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait(lambda: kept(r1, "staticd", "validate"), "staticd keeps no validation")
        r1.net.killRouterDaemons(["staticd"])
        out, _ = proc.communicate(timeout=60)
        assert proc.returncode != 0, out
        assert LOST_VALIDATING in out, out
        assert precision("running") == 6 and precision("candidate") == 6
        nothing_is_held(r1)
        edit_ok(r1, "merge", SYSTEM, data(3))
        assert precision("running") == 3
        start(r1, ["staticd"])
        wait(lambda: first_config(r1, "staticd"), "staticd's first configuration")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if "staticd" in r1.daemons_not_running():
            start(r1, ["staticd"])
        release_all(r1)
        edit_ok(r1, "merge", SYSTEM, data(6))


@pytest.mark.parametrize("phase", ["validate", "apply"])
def test_lost_backend_is_back_at_once(tgen, phase):
    """mgmtd is stopped while staticd goes and comes back: it finds the old
    connection closed and the new one waiting. The commit ends for the old
    one, the new one gets running as its first configuration."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe68::/64"
    running = routing(r1)
    mgmtd = r1.claim_locked_pidfile("/var/run/frr/mgmtd.pid")
    session = NativeSession(r1, "back-at-once-" + phase)
    try:
        hook(r1, "staticd", HOLD_VALIDATE if phase == "validate" else HOLD)
        req = session.edit("merge", "/", sid_data(r1, prefix), "running", True)
        wait(lambda: kept(r1, "staticd", phase), "staticd keeps nothing")
        assert mgmtd.signal(signal.SIGSTOP), "mgmtd is not there"
        try:
            r1.net.killRouterDaemons(["staticd"])
            start(r1, ["staticd"])
        finally:
            mgmtd.signal(signal.SIGCONT)
        if phase == "validate":
            refused_for_staticd(session, req, "the edit")
            assert routing(r1) == running and routing(r1, "candidate") == running
        else:
            answer = session.ok(req, "edit", "the edit")
            assert answer["changed"] and LOST_APPLYING in answer["text"], answer
            assert prefix in routing(r1)
        wait(lambda: first_config(r1, "staticd"), "staticd's first configuration")
        nothing_is_held(r1)
        if phase == "validate":
            assert staticd_sid(r1, prefix) is not None, "staticd runs the refused SID"
            answer = session.ok(
                session.edit("merge", "/", sid_data(r1, prefix), "running", True),
                "edit",
                "the next edit",
            )
            assert answer["changed"] and "STATICD" not in answer["text"], answer
        wait(lambda: staticd_sid(r1, prefix), "staticd's SID")
        session.close()
    finally:
        session.stop()
        if "staticd" in r1.daemons_not_running():
            start(r1, ["staticd"])
        release_all(r1)
        back_to_base(r1, [prefix])
