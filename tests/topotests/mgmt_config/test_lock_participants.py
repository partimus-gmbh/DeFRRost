#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A commit with two backends, and commits against the first configuration
of backends, in both directions.

One commit reaches zebra and staticd: a native edit of the root with a
description of r1-eth0 (zebra's) and a static route (staticd's), committed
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

The commit timer of mgmtd (600 s) is out of reach of a test.
"""

import copy
import json
import os
import re

import pytest
from lib.fe_session import NativeSession, transactions
from lib.mgmt_apply_order import HOLD, RELEASE, apply_state, held, hook, wait
from lib.mgmt_edit import config_subscribers, datastore
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

HOLD_VALIDATE = "mgmt backend test hold-validate"
RELEASE_VALIDATE = "mgmt backend test release-validate"
BASE = "10.60.0.0/24"
ROUTING = "/frr-routing:routing"
INTERFACES = "/frr-interface:lib"
LOST_APPLYING = "STATICD: went away before it applied the changes"
INIT_BUSY = "held by mgmtd for the initial configuration of a backend"
INIT_RETRY = "Unable to lock DS:running for init config of BE client '%s'"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    tgen.start_router()
    r1.vtysh_cmd("configure terminal\nip route %s blackhole" % BASE)
    wait(lambda: None if BASE in routing(r1) else "no %s" % BASE, "the base route")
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


def route_data(node, prefix):
    "The routing tree of running with only the base route renamed to prefix."
    tree = datastore(node, "running", ROUTING)
    proto = tree["frr-routing:routing"]["control-plane-protocols"][
        "control-plane-protocol"
    ][0]
    routes = proto["frr-staticd:staticd"]["route-list"]
    route = copy.deepcopy([r for r in routes if r["prefix"] == BASE][0])
    route["prefix"] = prefix
    proto["frr-staticd:staticd"]["route-list"] = [route]
    return tree


def both_backends(node, prefix, text):
    "Data of one commit for zebra (the description text) and staticd (the route)."
    data = route_data(node, prefix)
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
    "No transaction, the routes and the description of the test gone."
    wait(
        lambda: None if transactions(node) == 0 else "a transaction runs",
        "a commit outlived the test",
    )
    lines = ["configure terminal", "interface r1-eth0", "no description", "exit"]
    lines += ["no ip route %s blackhole" % prefix for prefix in prefixes]
    node.vtysh_cmd("\n".join(lines))
    assert description(node) is None
    for prefix in prefixes:
        assert prefix not in routing(node)


def zebra_route(node, prefix):
    "A check for wait(): zebra has prefix (None)."
    out = json.loads(node.vtysh_cmd("show ip route %s json" % prefix))
    return None if prefix in out else "zebra has no %s" % prefix


def test_loss_in_apply_waits_for_the_other_backend(tgen):
    """zebra and staticd keep the apply of one commit, staticd goes: the
    commit is not answered until zebra applied, then running takes it and
    the answer notes that staticd went."""
    r1 = tgen.gears["r1"]
    prefix = "10.61.0.0/24"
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
        wait(lambda: zebra_route(r1, prefix), "staticd's route after its start")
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
    prefix = "10.62.0.0/24"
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
        wait(lambda: zebra_route(r1, prefix), "staticd's route after its start")
    finally:
        r1.vtysh_cmd("no debug mgmt transaction")
        session.stop()
        if "staticd" in r1.daemons_not_running():
            start(r1, ["staticd"])
        release_all(r1)
        back_to_base(r1, [prefix])


def validate_answer(node, prefix):
    """A native session locks the legacy candidate, stages the route and
    validates it, then takes it out again: mgmtd's answer to the
    validation."""
    session = NativeSession(node, "validate")
    try:
        session.ok(session.lock("candidate", "legacy"), "lock", "lock the candidate")
        staged = session.edit("merge", ROUTING, route_data(node, prefix))
        session.ok(staged, "edit", "stage the route")
        answer = session.wait_answer(session.commit("validate"), "the validation")
        session.ok(
            session.edit("remove", route_xpath(node, prefix)),
            "edit",
            "take the route out of the candidate",
        )
        session.close()
    finally:
        session.stop()
    return answer


def route_xpath(node, prefix):
    tree = datastore(node, "running", ROUTING)
    proto = tree["frr-routing:routing"]["control-plane-protocols"][
        "control-plane-protocol"
    ][0]
    base = [
        r for r in proto["frr-staticd:staticd"]["route-list"] if r["prefix"] == BASE
    ][0]
    return (
        "%s/control-plane-protocols/control-plane-protocol"
        "[type='%s'][name='%s'][vrf='%s']/frr-staticd:staticd"
        "/route-list[prefix='%s'][src-prefix='%s'][afi-safi='%s']"
        % (
            ROUTING,
            proto["type"],
            proto["name"],
            proto["vrf"],
            prefix,
            base["src-prefix"],
            base["afi-safi"],
        )
    )


def committing_edit_answer(node, prefix):
    "A native edit of running that adds the route, committed at once: the answer."
    session = NativeSession(node, "committing-edit")
    try:
        req = session.edit("merge", "/", route_data(node, prefix), "running", True)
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
    prefix = "10.63.0.0/24"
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
    wait(lambda: zebra_route(r1, BASE), "the base route after the restarts")


def test_first_config_waits_for_validate_only_commit(tgen):
    """staticd keeps the validation of a validate-only commit, zebra starts
    again meanwhile: its first configuration waits (mgmtd retries it) and
    comes once the validation ended."""
    r1 = tgen.gears["r1"]
    prefix = "10.64.0.0/24"
    session = NativeSession(r1, "validate-held")
    try:
        session.ok(session.lock("candidate", "legacy"), "lock", "lock the candidate")
        staged = session.edit("merge", ROUTING, route_data(r1, prefix))
        session.ok(staged, "edit", "stage the route")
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
            session.edit("remove", route_xpath(r1, prefix)),
            "edit",
            "take the route out of the candidate",
        )
        session.close()
    finally:
        session.stop()
        if "zebra" in r1.daemons_not_running():
            start(r1, ["zebra"])
        release_all(r1)
        back_to_base(r1, [prefix])
    wait(lambda: zebra_route(r1, BASE), "the base route after the restart")
