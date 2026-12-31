#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Tests for lib/keepalived.py: the files that keepalived removes when it stops are in
memory, and a keepalived that does not stop is described.

No topology and no keepalived: a process of the shell takes its place.
"""

import os
import subprocess
import sys
import types

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import keepalived

ENDS = "trap 'echo ended; exit 0' TERM; echo runs; while :; do sleep 0.05; done"
HANGS = "trap '' TERM; echo runs; while :; do sleep 0.05; done"


class Node:
    "Runs the script in place of keepalived, and notes the command."

    name = "h1"

    def __init__(self, rundir, script):
        self.net = types.SimpleNamespace(rundir=str(rundir))
        self.script = script
        self.command = None

    def popen(self, command, **kwargs):
        self.command = command
        return subprocess.Popen(["sh", "-c", self.script], **kwargs)

    def claim_pidfile(self, _path, _program):
        return None


@pytest.fixture(name="speaker")
def fixture_speaker(tmp_path, monkeypatch):
    monkeypatch.setattr(keepalived, "check_features", lambda node, dev: "keepalived")
    monkeypatch.setattr(keepalived, "render_config", lambda *_: "the configuration\n")

    def wait_for_the_log(self, _func, _timeout, _what):
        while not self.log_tail().endswith("runs\n"):
            pass

    monkeypatch.setattr(keepalived.Keepalived, "wait", wait_for_the_log)
    made = []

    def make(script):
        made.append(keepalived.Keepalived(Node(tmp_path, script)))
        return made[-1]

    yield make
    for k in made:
        if k.proc is not None:
            k.proc.kill()
            k.proc.wait()


def start(k):
    k.start([types.SimpleNamespace(name="vi1", interface="eth0")])
    paths = [word for word in k.node.command if os.sep in word]
    assert len(paths) == 4, k.node.command
    return [path.split("=")[-1] for path in paths]


def test_the_files_are_in_memory_while_it_runs(speaker, tmp_path):
    k = speaker(ENDS)
    for run in (1, 2):
        paths = start(k)
        assert all(path.startswith("/dev/shm/") for path in paths), paths
        assert k.conf in paths and k.pidfile in paths and k.vrrp_pidfile in paths
        k.stop()
        assert not os.path.exists(paths[0])
        assert k.log == str(tmp_path / "keepalived" / "keepalived.log")
        assert k.log_tail().count("ended") == run
        assert os.path.exists(k.conf)


def test_one_that_hangs_is_killed_and_described(speaker, tmp_path):
    k = speaker(HANGS)
    memory = start(k)[0]
    pid = k.proc.pid
    with pytest.raises(AssertionError, match=r"did not stop on SIGTERM \(%d " % pid):
        k.stop(timeout=0.3)
    assert k.proc is None and not os.path.exists(memory)
    assert "runs" in (tmp_path / "keepalived" / "keepalived.log").read_text()
