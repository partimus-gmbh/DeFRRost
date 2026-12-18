#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A terminal session of mgmtd (its TCP vty, not vtysh) whose request to mgmtd
is outstanding: an MD-CLI validate that zebra keeps before its validation
(`mgmt backend test hold-validate`).

- Its next line does not run while the request is outstanding: it is
  refused, mgmtd runs on, the request ends as asked.
- Its connection closes during the validate of its exclusive mode: the
  session ends when the validate has ended, and its change not committed
  goes with it.
"""

import os
import sys

import pytest
from lib.mgmt_apply_order import apply_state, hook, wait
from lib.mgmt_edit import lock_holder, mgmtd_sound
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lock_lib import (
    HOLD_VALIDATE,
    RELEASE_VALIDATE,
    Terminal,
    l3vpn,
    names,
    no_transaction,
    reset,
)

pytestmark = [pytest.mark.mgmtd]

# lib/vty.c: a line of a session whose request is outstanding
WAITS = "waits for its answer"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    tgen.start_router()
    # a terminal of mgmtd's vty without a password
    r1.vtysh_cmd("configure terminal\nline vty\nno login", daemon="mgmtd")
    yield tgen
    tgen.stop_topology()


def reset_if_running(node):
    "reset() for a finally block: an ended mgmtd keeps the test's own failure."
    if "mgmtd" not in node.daemons_not_running():
        reset(node)


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def zebra_keeps(node):
    "A check for wait(): zebra keeps a commit before its validation (None)."
    state = apply_state(node, "zebra")
    return None if state.get("validateHeld") else "zebra keeps none: %s" % state


def release(node):
    node.net.cmd_status("vtysh -d zebra -c '%s'" % RELEASE_VALIDATE, warn=False)


def test_terminal_answers(tgen):
    r1 = tgen.gears["r1"]
    term = Terminal(r1)
    try:
        out = term.md("edit-config read-only", "quit-config")
        assert "Read-only mode" in out, "no MD-CLI on the terminal:\n%s%s" % (
            term.banner,
            out,
        )
    finally:
        term.close()


def test_line_during_an_outstanding_validate(tgen):
    """A validate of T71 is outstanding, the terminal sends a second one
    in the same write: it does not run, mgmtd runs on, the first validate
    ends after zebra's release and the terminal goes on."""
    r1 = tgen.gears["r1"]
    hook(r1, "zebra", HOLD_VALIDATE)
    term = Terminal(r1)
    try:
        out = term.md("edit-config global", l3vpn("T71"))
        out = term.md("validate", "validate", wait=3)
        wait(lambda: zebra_keeps(r1), "zebra did not keep the validate")
        mgmtd_sound(r1)
        assert WAITS in out, "the second validate was not refused:\n" + out
        release(r1)
        wait(lambda: no_transaction(r1), "the validate did not end")
        out = term.md("discard", "quit-config")
        assert "Left the global mode" in out, out
        mgmtd_sound(r1)
    finally:
        release(r1)
        term.close()
        reset_if_running(r1)


def test_close_during_the_validate_of_the_exclusive_mode(tgen):
    """The exclusive mode of the terminal adds T72 and validates it, zebra
    keeps the validate, the connection closes. After zebra's release the
    session has ended: T72 is in neither datastore, nothing holds the
    model-driven candidate."""
    r1 = tgen.gears["r1"]
    hook(r1, "zebra", HOLD_VALIDATE)
    term = Terminal(r1)
    try:
        out = term.md("edit-config exclusive", l3vpn("T72"))
        assert names(r1, "candidate") == ["T72"], out
        term.md("validate")
        wait(lambda: zebra_keeps(r1), "zebra did not keep the validate")
        term.close()
        release(r1)
        wait(lambda: no_transaction(r1), "the validate did not end")
        wait(
            lambda: (
                None
                if lock_holder(r1, "candidate", "md-cli") is None
                else "held by %s" % lock_holder(r1, "candidate", "md-cli")
            ),
            "the exclusive session did not end",
        )
        assert names(r1, "candidate") == [], (
            "the change of an exclusive session whose connection closed during its validate stays in the candidate: %s"
            % names(r1, "candidate")
        )
        mgmtd_sound(r1)
    finally:
        release(r1)
        term.close()
        reset_if_running(r1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
