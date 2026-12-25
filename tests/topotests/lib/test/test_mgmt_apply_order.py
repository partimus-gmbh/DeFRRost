#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tests of deliver() in lib/mgmt_apply_order.py against backends played
here: the order it
establishes by itself, and that no hold outlives a failure.
"""

import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib.mgmt_apply_order import (  # noqa: E402
    HOLD,
    RELEASE,
    STATE,
    commit_args,
    deliver,
)
from lib.mgmt_edit import _session  # noqa: E402

TXN = 7


class Backend:
    "One backend's test hook: hold, the kept apply, the last one applied."

    def __init__(self, delay=0):
        self.hold = False
        self.held = False
        self.applied = 0
        # how many apply-state reads pass before an apply that is not held is done
        self.delay = delay
        self.arrived = False
        self.releases = 0
        self.fail_release = 0
        self.fail_hold = False

    def apply_arrives(self):
        if self.hold:
            self.held = True
        else:
            self.arrived = True

    def state(self):
        if self.arrived and not self.applied:
            if self.delay:
                self.delay -= 1
            else:
                self.applied = TXN
        state = {"hold": self.hold, "held": self.held}
        if self.held:
            state["heldTxnId"] = TXN
        if self.applied:
            state["appliedTxnId"] = self.applied
        return state


class Commit:
    "The vtysh process of the commit: it ends when every backend applied."

    def __init__(self, backends):
        self.backends = backends
        self.returncode = None
        self.killed = False
        for backend in backends.values():
            backend.apply_arrives()

    def poll(self):
        if self.killed or all(b.applied for b in self.backends.values()):
            self.returncode = 0
            return 0
        return None

    def communicate(self):
        return (b"", None)

    def kill(self):
        self.killed = True


class Net:
    def __init__(self, backends):
        self.backends = backends
        self.commit = None
        self.calls = []

    def cmd_status(self, cmd, warn=True):
        m = re.match(r"vtysh -d (\S+) -c '(.*)'$", cmd)
        daemon, command = m.group(1), m.group(2)
        backend = self.backends[daemon]
        self.calls.append((daemon, command))
        if command == HOLD:
            if backend.fail_hold:
                return 1, "% hold failed\n", ""
            backend.hold = True
            return 0, "", ""
        if command == RELEASE:
            backend.releases += 1
            if backend.fail_release:
                backend.fail_release -= 1
                return 1, "% release failed\n", ""
            was_held = backend.held
            backend.hold = backend.held = False
            if was_held:
                backend.applied = TXN
            return 0, "", ""
        if command == STATE:
            return 0, json.dumps(backend.state()), ""
        raise AssertionError(cmd)

    def popen(self, args, **kwargs):
        self.commit = Commit(self.backends)
        return self.commit


class Router:
    name = "r1"

    def __init__(self, backends):
        self.net = Net(backends)


def make(**backends):
    return Router(backends), backends


def test_the_first_daemon_applied_when_the_block_starts():
    """bgpd applies only after a few reads of its state: the block starts
    when it applied, not when zebra keeps its apply."""
    router, backends = make(bgpd=Backend(delay=3), zebra=Backend())
    with deliver(router, ("bgpd", "zebra"), [("merge", "/x", {})]) as release:
        assert backends["bgpd"].applied == TXN, backends["bgpd"].state()
        assert backends["zebra"].held
        release()
        assert backends["zebra"].applied == TXN


def test_a_failed_release_is_released_again_in_cleanup():
    """zebra's first release fails: the cleanup releases zebra again, and
    the commit does not run on."""
    router, backends = make(bgpd=Backend(), zebra=Backend())
    backends["zebra"].fail_release = 1
    with pytest.raises(AssertionError):
        with deliver(router, ("bgpd", "zebra"), [("merge", "/x", {})]) as release:
            release()
    assert backends["zebra"].releases == 2, router.net.calls
    assert not backends["zebra"].hold and not backends["zebra"].held


def test_a_failed_hold_releases_the_holds_before_it():
    """The hold of the third daemon fails: the second daemon's hold is
    ended, no commit is started."""
    router, backends = make(bgpd=Backend(), zebra=Backend(), staticd=Backend())
    backends["staticd"].fail_hold = True
    with pytest.raises(AssertionError):
        with deliver(router, ("bgpd", "zebra", "staticd"), [("merge", "/x", {})]):
            pass
    assert not backends["zebra"].hold, router.net.calls
    assert router.net.commit is None


def test_commit_args_write_an_edit_as_the_mgmt_edit_session_does():
    """A remove carries no data: its line ends at the path, as in every
    other MD-CLI session of the library."""
    edits = [
        ("remove", "/frr-vrf:vrf[name='RED']", None),
        ("merge", "/frr-services:services", {"frr-services:services": {}}),
    ]
    args = commit_args(edits)
    assert args[0] == "vtysh", args
    assert args[1::2] == ["-c"] * (len(args) // 2), args
    assert args[2::2] == _session(edits), args
    assert "edit remove /frr-vrf:vrf[name='RED']" in args, args
