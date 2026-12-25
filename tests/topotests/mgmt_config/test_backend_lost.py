#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A backend that goes while mgmtd waits for its reply to a commit.

A native edit of running, committed at once, adds a static SID.
staticd keeps the CFG_REQ of its commit (`mgmt backend test hold-validate`)
or its CFG_APPLY_REQ (`mgmt backend test hold-apply`), and the test stops
staticd while mgmtd waits for the reply.

- A released hold of the validation lets the commit succeed.
- staticd goes before it validated the commit: the commit fails with the
  reason and running stays as it was. No backend applies a configuration
  that one of them never validated, and staticd does not get it when it
  starts again.
- staticd goes while it applies the commit: the other backends applied
  it, running takes it, and the answer notes that staticd went. staticd
  gets running when it starts again.
"""

import copy
import json
import os
import subprocess

import pytest
from lib.mgmt_apply_order import HOLD, apply_state, held, hook, wait
from lib.mgmt_edit import FE_CLIENT, datastore
from lib.static_sids import has_sid, sid_text
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

HOLD_VALIDATE = "mgmt backend test hold-validate"
RELEASE_VALIDATE = "mgmt backend test release-validate"
BASE = "fcbb:bbbb:1:fe20::/64"
ROUTING = "/frr-routing:routing"
LOST_VALIDATING = "staticd went away before it validated the changes"
LOST_APPLYING = "STATICD: went away before it applied the changes"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    tgen.start_router()
    r1.vtysh_cmd("configure terminal\n" + sid_text(BASE))
    wait(lambda: None if BASE in running(r1) else "no %s" % BASE, "the base SID")
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def running(router):
    "The routing tree of mgmtd's running datastore, as JSON text."
    return json.dumps(datastore(router, "running", ROUTING))


def proposal(router, prefix):
    """The routing tree of running with the base SID renamed to prefix
    alone: a merge of it adds that SID, which concerns staticd only."""
    tree = datastore(router, "running", ROUTING)
    proto = tree["frr-routing:routing"]["control-plane-protocols"][
        "control-plane-protocol"
    ][0]
    sids = proto["frr-staticd:staticd"]["segment-routing"]["srv6"]["static-sids"]
    entry = copy.deepcopy([e for e in sids["sid"] if e["sid"] == BASE][0])
    entry["sid"] = prefix
    sids["sid"] = [entry]
    return tree


def start_commit(router, prefix):
    """A native edit of running that adds the SID prefix, committed at
    once, running. fe_client prints CHANGED and the notes of the answer,
    or REFUSED and the reason (exit 3)."""
    path = os.path.join(router.gearlogdir, "proposal-%s.json" % prefix.split("/")[0])
    with open(path, "w", encoding="utf-8") as out:
        json.dump(proposal(router, prefix), out)
    return router.net.popen(
        [FE_CLIENT, "--edit", "merge", "/", "--format", "json", "--data", path],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def commit_answer(proc):
    "The exit status and the output of the commit proc, which must end."
    try:
        out, _ = proc.communicate(timeout=60)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    logger.info("commit: %d\n%s", proc.returncode, out)
    return proc.returncode, out


def validation_held(router):
    "A check for wait(): staticd keeps a CFG_REQ (None), else why not."
    state = apply_state(router, "staticd")
    return None if state.get("validateHeld") else "staticd keeps none: %s" % state


def restart_staticd(router):
    "Start staticd again, it is connected and has its first configuration."
    error = router.net.startRouterDaemons(["staticd"], replay_config=False)
    assert error == "", "starting staticd: %s" % error

    def first_config():
        state = apply_state(router, "staticd")
        if state.get("connected") and state.get("initialConfig"):
            return None
        return "staticd has no first configuration: %s" % state

    wait(first_config, "staticd after its start")


def staticd_sid(router, prefix):
    "Whether staticd runs the static SID prefix."
    return has_sid(router, prefix)


def test_validation_released(tgen):
    """A hold of the validation keeps the commit open, its release lets it
    succeed. The hook shows the hold off, set, holding and off again."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe21::/64"
    state = apply_state(r1, "staticd")
    assert not state.get("validateHold") and not state.get("validateHeld"), state
    hook(r1, "staticd", HOLD_VALIDATE)
    state = apply_state(r1, "staticd")
    assert state.get("validateHold") and not state.get("validateHeld"), state
    proc = start_commit(r1, prefix)
    try:
        wait(lambda: validation_held(r1), "the CFG_REQ did not reach staticd")
        assert proc.poll() is None, "the commit was answered during the hold"
        assert prefix not in running(r1)
    finally:
        hook(r1, "staticd", RELEASE_VALIDATE)
    status, out = commit_answer(proc)
    assert status == 0 and "CHANGED" in out.split(), out
    state = apply_state(r1, "staticd")
    assert not state.get("validateHold") and not state.get("validateHeld"), state
    assert prefix in running(r1)
    wait(lambda: None if staticd_sid(r1, prefix) else "no SID", "the SID")


def test_lost_while_validating(tgen):
    """staticd goes before it validated the commit: the commit fails with
    the reason, running stays as it was, and staticd does not get the
    change when it starts again."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe22::/64"
    before = running(r1)
    hook(r1, "staticd", HOLD_VALIDATE)
    proc = start_commit(r1, prefix)
    try:
        wait(lambda: validation_held(r1), "the CFG_REQ did not reach staticd")
        r1.net.killRouterDaemons(["staticd"])
        status, out = commit_answer(proc)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert (
        LOST_VALIDATING in out
    ), "a commit that staticd never validated was answered: %d\n%s" % (status, out)
    assert status == 3 and "CHANGED" not in out.split(), out
    assert running(r1) == before, running(r1)
    restart_staticd(r1)
    assert prefix not in running(r1)
    # the base SID shows that staticd applied its first configuration
    wait(lambda: None if staticd_sid(r1, BASE) else "no SID", "the base SID")
    assert not staticd_sid(r1, prefix)


def test_lost_while_applying(tgen):
    """staticd goes while it applies the commit: running takes it, the
    answer notes that staticd went, and staticd gets the SID when it
    starts again."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe23::/64"
    hook(r1, "staticd", HOLD)
    proc = start_commit(r1, prefix)
    try:
        wait(lambda: held(r1, "staticd"), "the apply did not reach staticd")
        r1.net.killRouterDaemons(["staticd"])
        status, out = commit_answer(proc)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert LOST_APPLYING in out, (status, out)
    assert status == 0 and "CHANGED" in out.split(), out
    assert prefix in running(r1)
    restart_staticd(r1)
    wait(lambda: None if staticd_sid(r1, prefix) else "no SID", "the SID")
