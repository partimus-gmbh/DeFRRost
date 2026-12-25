#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Replacements of the model-driven candidate while it holds changes that are
not committed.

A global MD-CLI session adds the bridge domain T5 and leaves the mode, the shared
candidate keeps T5. A change that would replace the whole model-driven
part of the candidate is then refused, with "the candidate holds changes
that are not committed", and T5 stays: entering the exclusive mode, load
replace and rollback of the MD-CLI, a native replace or delete of the
root, and the load of a file with a YANG section (refused by mgmtd's
answer to the load request, the engine that holds the changes named). Taking
T5 back with a whole discard is allowed: it is the way out of the refusal.
"""

import json
import os
import sys

import pytest
from lib.fe_session import NativeSession
from lib.md_cli import md, md_ok
from lib.mgmt_edit import datastore, rejections
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lock_lib import ROUTING, vpls, names, reset, services_data

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

DIRTY = "the candidate holds changes that are not committed"
# the refusal of a YANG section on such a candidate (mgmtd/mgmt_yang_section.c)
# mgmtd's answer to a load request on a candidate the MD-CLI changed
SECTION_DIRTY = "load-answer refused reason=dirty names=md-cli"
FILE = "/tmp/lock-dirty.json"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def leave_t5(node):
    "A global MD-CLI session adds T5 and leaves, the shared candidate keeps it."
    out = md_ok(node, ["edit-config global", vpls("T5"), "quit-config"])
    assert "keeps the changes" in out, out
    assert names(node, "candidate") == ["T5"] and names(node) == []


def kept(node, what, out):
    """T5 survived what in the candidate, what was refused with DIRTY, and
    running did not change."""
    candidate = names(node, "candidate")
    assert "T5" in candidate, "%s erased the changes not committed: %s\n%s" % (
        what,
        candidate,
        out,
    )
    assert DIRTY in out, "%s was not refused as the candidate holds changes:\n%s" % (
        what,
        out,
    )
    assert names(node) == [], names(node)


def test_exclusive_entry_on_dirty_candidate(tgen):
    "Entering the exclusive mode is refused, T5 stays."
    r1 = tgen.gears["r1"]
    try:
        leave_t5(r1)
        out = md(r1, ["edit-config exclusive", "quit-config"])
        kept(r1, "the entry of the exclusive mode", out)
    finally:
        reset(r1)


def test_load_replace_on_dirty_candidate(tgen):
    "load replace in a global session is refused, T5 stays and T6 is not loaded."
    r1 = tgen.gears["r1"]
    try:
        leave_t5(r1)
        write_daemon_file(r1, FILE, json.dumps(services_data("T6")))
        out = md(r1, ["edit-config global", "load replace " + FILE, "quit-config"])
        kept(r1, "load replace", out)
        assert "T6" not in names(r1, "candidate")
    finally:
        r1.cmd("rm -f " + FILE)
        reset(r1)


def test_rollback_on_dirty_candidate(tgen):
    """rollback in a global session to a commit without T5 is refused, T5
    stays."""
    r1 = tgen.gears["r1"]
    try:
        for lines in ([vpls("T7")], ["delete /configure services"]):
            md_ok(r1, ["edit-config exclusive"] + lines + ["commit", "quit-config"])
        leave_t5(r1)
        out = md(r1, ["edit-config global", "rollback 1", "quit-config"])
        kept(r1, "rollback", out)
    finally:
        reset(r1)


def native_root_edit(node, op, data):
    """A native candidate edit of the root "/" with op and data: mgmtd's
    answer."""
    session = NativeSession(node, "root-" + op)
    try:
        req = session.edit(op, "/", data)
        answer = session.wait_answer(req, "the root %s got no answer" % op)
        session.close()
    finally:
        session.stop()
    return answer


def test_native_root_replace_on_dirty_candidate(tgen):
    """A native replace of the root with running's routing tree and an
    empty frr-services is refused, T5 stays and the legacy candidate is
    running's."""
    r1 = tgen.gears["r1"]
    try:
        leave_t5(r1)
        data = dict(datastore(r1, "running", ROUTING))
        answer = native_root_edit(r1, "replace", data)
        kept(r1, "a native replace of the root", json.dumps(answer))
        assert answer["code"] == "error", answer
    finally:
        reset(r1)


def test_native_root_delete_on_dirty_candidate(tgen):
    "A native delete of the root is refused, T5 stays."
    r1 = tgen.gears["r1"]
    try:
        leave_t5(r1)
        answer = native_root_edit(r1, "delete", None)
        kept(r1, "a native delete of the root", json.dumps(answer))
        assert answer["code"] == "error", answer
    finally:
        reset(r1)


def test_section_load_on_dirty_candidate(tgen):
    """vtysh -f of a file with a YANG section only: the load request is
    refused with the engine named, before it replaced anything, T5 stays
    and T8 is not loaded."""
    r1 = tgen.gears["r1"]
    conf = "/tmp/lock-dirty.conf"
    try:
        leave_t5(r1)
        write_daemon_file(
            r1, conf, "yang-config json\n%s\n" % json.dumps(services_data("T8"))
        )
        status, out, err = r1.net.cmd_status("timeout 120 vtysh -f " + conf, warn=False)
        assert status != 0, out + err
        assert SECTION_DIRTY in out + err, out + err
        assert names(r1, "candidate") == ["T5"] and names(r1) == []
    finally:
        r1.cmd("rm -f " + conf)
        reset(r1)


def test_discard_on_dirty_candidate(tgen):
    """A whole discard in a global session takes T5 back without a
    refusal: it is the way out of the refusals above."""
    r1 = tgen.gears["r1"]
    try:
        leave_t5(r1)
        out = md(r1, ["edit-config global", "discard", "quit-config"])
        assert not rejections(out), out
        assert names(r1, "candidate") == [] and names(r1) == []
    finally:
        reset(r1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
