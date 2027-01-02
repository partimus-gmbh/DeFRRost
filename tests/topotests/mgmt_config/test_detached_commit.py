#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A commit of mgmtd that outlives the client it is for.

A native frontend client starts a commit and goes while staticd keeps the
commit's CFG_REQ (`mgmt backend test hold-validate`) or its CFG_APPLY_REQ
(`mgmt backend test hold-apply`): mgmtd frees the client's adapter and its
session, the commit runs on when staticd is released. A backend that goes
during its own first configuration is freed the same way while that
commit is open. mgmtd ends with a commit whose client went.

mgmtd must neither write to nor read from what it freed. The runners build
with AddressSanitizer: a use after free ends mgmtd and leaves a report in
the log directory. Every test asserts that mgmtd still runs and that no
report of mgmtd is there, not the time anything takes.

The statistics of a commit whose client stayed are shown by `show mgmt
frontend-adapter all detail`: the counts and times of the last commit are
those of the last commit.
"""

import copy
import glob
import json
import os
import re
import signal
import subprocess

import pytest
from lib.mgmt_apply_order import HOLD, RELEASE, apply_state, held, hook, wait
from lib.mgmt_edit import FE_CLIENT, backend_init_held, datastore
from lib.static_sids import sid_text
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

HOLD_VALIDATE = "mgmt backend test hold-validate"
RELEASE_VALIDATE = "mgmt backend test release-validate"
BASE = "fcbb:bbbb:1:fe40::/64"
ROUTING = "/frr-routing:routing"
CLIENT = "test-client"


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


def start_commit(router, prefix, validate=False):
    """A native client that adds the SID prefix: an edit of running,
    committed at once, or with validate a COMMIT that validates the
    candidate only."""
    path = os.path.join(router.gearlogdir, "proposal-%s.json" % prefix.split("/")[0])
    with open(path, "w", encoding="utf-8") as out:
        json.dump(proposal(router, prefix), out)
    cmd = [FE_CLIENT, "--edit", "merge", "/", "--format", "json", "--data", path]
    if validate:
        cmd.append("--validate")
    return router.net.popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def asan_reports(router):
    "The AddressSanitizer reports of the router's mgmtd, as text."
    texts = []
    for path in glob.glob(
        os.path.join(router.net.logdir, "%s.asan.mgmtd*" % router.name)
    ):
        with open(path, encoding="utf-8", errors="replace") as report:
            texts.append(report.read())
    return "\n".join(texts)


def mgmtd_sound(router):
    "AddressSanitizer reported nothing of mgmtd, and mgmtd runs."
    reports = asan_reports(router)
    assert not reports, "AddressSanitizer on mgmtd:\n%s" % reports[:4000]
    assert "mgmtd" not in router.daemons_not_running(), "mgmtd does not run"


def no_transaction(router):
    """A check for wait(): mgmtd has no transaction (None), or it ended
    with a report of AddressSanitizer (None, mgmtd_sound() shows it)."""
    if asan_reports(router) or "mgmtd" in router.daemons_not_running():
        return None
    out = router.vtysh_cmd("show mgmt transaction all")
    return None if re.search(r"Total: 0\b", out) else out


def client_gone(router, proc):
    "End the native client proc and wait until mgmtd freed its adapter."
    proc.kill()
    out, _ = proc.communicate()
    logger.info("client ended: %s\n%s", proc.returncode, out)

    def freed():
        out = router.vtysh_cmd("show mgmt frontend-adapter all")
        return "%s has an adapter: %s" % (CLIENT, out) if CLIENT in out else None

    wait(freed, "mgmtd after the client went")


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


def client_gone_while_held(router, prefix, hold, is_held, release, validate=False):
    """A native client starts a commit of prefix, staticd keeps it at hold,
    the client goes, then staticd is released and the commit ends."""
    hook(router, "staticd", hold)
    proc = start_commit(router, prefix, validate)
    try:
        wait(lambda: is_held(router), "staticd did not keep the commit")
        assert proc.poll() is None, "the commit was answered during the hold"
        client_gone(router, proc)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    hook(router, "staticd", release)
    wait(lambda: no_transaction(router), "the commit after the release")


def test_client_gone_while_validating(tgen):
    """The client goes while staticd validates its commit: the commit runs
    on to the apply at the release, running takes the SID."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe41::/64"
    client_gone_while_held(r1, prefix, HOLD_VALIDATE, validation_held, RELEASE_VALIDATE)
    mgmtd_sound(r1)
    assert prefix in running(r1)


def test_client_gone_while_applying(tgen):
    """The client goes while staticd applies its commit: the commit ends at
    the release, running takes the SID."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe42::/64"
    client_gone_while_held(r1, prefix, HOLD, lambda r: held(r, "staticd"), RELEASE)
    mgmtd_sound(r1)
    assert prefix in running(r1)


def backend_gone_in_first_configuration(router, hold, is_held):
    """staticd starts again and keeps its first configuration at hold, then
    it goes. It gets running when it starts once more."""
    router.net.killRouterDaemons(["staticd"])
    with backend_init_held(router):
        error = router.net.startRouterDaemons(["staticd"], replay_config=False)
        assert error == "", "starting staticd: %s" % error

        def connected():
            state = apply_state(router, "staticd")
            return None if state.get("connected") else "not connected: %s" % state

        wait(connected, "staticd after its start")
        hook(router, "staticd", hold)
    wait(lambda: is_held(router), "staticd did not keep its first configuration")
    router.net.killRouterDaemons(["staticd"])
    wait(lambda: no_transaction(router), "the first configuration after staticd went")
    mgmtd_sound(router)
    restart_staticd(router)
    assert BASE in running(router)


def test_backend_gone_while_validating_its_first_configuration(tgen):
    "staticd goes while it validates its first configuration."
    r1 = tgen.gears["r1"]
    backend_gone_in_first_configuration(r1, HOLD_VALIDATE, validation_held)


def test_backend_gone_while_applying_its_first_configuration(tgen):
    "staticd goes while it applies its first configuration."
    r1 = tgen.gears["r1"]
    backend_gone_in_first_configuration(r1, HOLD, lambda r: held(r, "staticd"))


def vty_commit_stats(router):
    """The commit statistics of mgmtd's own vty client, from show mgmt
    frontend-adapter all detail: {name: value}. No native client is
    connected, so it is the one adapter there. mgmtd names it by its file
    descriptor (Unknown-FD-N): it sends no session request with a name."""
    out = router.vtysh_cmd("show mgmt frontend-adapter all detail")
    adapters = []
    for line in out.splitlines():
        words = line.strip().split(":", 1)
        if words[0] == "Client":
            adapters.append({})
        elif adapters and len(words) == 2:
            adapters[-1].setdefault(words[0].strip(), words[1].strip())
    assert len(adapters) == 1, "not one frontend adapter:\n%s" % out
    return adapters[0]


PER_COMMIT_TIMES = (
    "Prep-Config Start",
    "Txn-Create Start",
    "Apply-Config Start",
    "Apply-Config End",
    "Txn-Delete Start",
)
PER_COMMIT_COUNTS = ("Last-Commit-CfgData-Reqs", "Last-Commit-CfgApply-Reqs")


def test_statistics_of_a_commit_whose_client_stayed(tgen):
    """Two commits of a SID each by mgmtd's vty client, which stays: the
    statistics show each as the last commit, its times are its own and its
    counts are those of one commit, not a sum."""
    r1 = tgen.gears["r1"]
    shown = []
    for prefix in ("fcbb:bbbb:1:fe43::/64", "fcbb:bbbb:1:fe44::/64"):
        r1.vtysh_cmd("configure terminal\n" + sid_text(prefix))
        wait(lambda: None if prefix in running(r1) else "no %s" % prefix, prefix)
        shown.append(vty_commit_stats(r1))
    logger.info("statistics: %s", shown)
    first, second = shown
    assert int(second["Num-Commits"]) > int(first["Num-Commits"]), shown
    for name in PER_COMMIT_TIMES:
        assert second[name] != first[name], "%s not of the last commit: %s" % (
            name,
            shown,
        )
    for name in PER_COMMIT_COUNTS:
        assert int(second[name]) == int(first[name]) > 0, "%s: %s" % (name, shown)


def test_client_gone_while_validating_only(tgen):
    """The client of a validate-only COMMIT goes while staticd validates
    it: the commit ends at the release, running stays."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe45::/64"
    client_gone_while_held(
        r1, prefix, HOLD_VALIDATE, validation_held, RELEASE_VALIDATE, validate=True
    )
    mgmtd_sound(r1)
    assert prefix not in running(r1)


def test_end_with_a_commit_whose_client_went(tgen):
    """mgmtd ends on SIGTERM while staticd keeps the CFG_REQ of a commit
    whose client went. Last: mgmtd does not start again."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe46::/64"
    hook(r1, "staticd", HOLD_VALIDATE)
    proc = start_commit(r1, prefix)
    try:
        wait(lambda: validation_held(r1), "the CFG_REQ did not reach staticd")
        client_gone(r1, proc)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    mgmtd = [p for name, p in r1.net.listDaemons() if name == "mgmtd"]
    assert len(mgmtd) == 1, "mgmtd: %s" % mgmtd
    assert mgmtd[0].signal(signal.SIGTERM), "mgmtd ended before SIGTERM"
    assert mgmtd[0].wait(30), "mgmtd did not end within 30 s of SIGTERM"
    r1.net.daemonsEndedByTest(["mgmtd"])
    reports = asan_reports(r1)
    assert not reports, "AddressSanitizer on mgmtd:\n%s" % reports[:4000]


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
