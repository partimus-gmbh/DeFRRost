#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
watchfrr that ends takes the restart command along that it has started, with
all processes of that one: whoever stops FRR would else have daemons started
behind the stop. r1 runs no other daemon, so watchfrr starts all at once.
"""

import os
import signal
import subprocess
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# it says who it is, and is at work for longer than the test
COMMAND = """#!/bin/sh
sleep 600 &
echo "$$ $!" > %s.new
mv %s.new %s
wait
"""


@pytest.fixture(scope="module")
def r1(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    yield tgen.gears["r1"]
    tgen.stop_topology()


@pytest.mark.parametrize("sig", ["SIGTERM", "SIGINT", "SIGUSR1"])
def test_the_command_ends_with_watchfrr(r1, sig):
    node_dir = os.path.join(r1.net.logdir, r1.name, sig)
    os.makedirs(node_dir)
    command = os.path.join(node_dir, "command.sh")
    pids = os.path.join(node_dir, "pids")
    with open(command, "w", encoding="ascii") as out:
        out.write(COMMAND % (pids, pids, pids))
    os.chmod(command, 0o755)
    watch = r1.popen(
        [
            "%s/watchfrr" % r1.net.daemondir,
            "--statedir=%s" % node_dir,
            "--restart=%s %%s" % command,
            "--pid-file=%s/watchfrr.pid" % node_dir,
            "--log=file:%s/watchfrr.log" % node_dir,
            "--log-level=debug",
            "zebra",
            "staticd",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    held = []
    try:
        _, there = topotest.run_and_expect(
            lambda: os.path.exists(pids), True, count=60, wait=0.5
        )
        assert there, "watchfrr has not run its restart command"
        with open(pids, encoding="ascii") as numbers:
            shell, child = numbers.read().split()
        held = [
            r1.claim_process(shell, "command.sh"),
            r1.claim_process(child, "sleep"),
        ]
        assert None not in held
        watch.send_signal(getattr(signal, sig))
        watch.wait(timeout=30)
        assert [process.wait(5) for process in held] == [True, True]
    finally:
        watch.kill()
        for process in held:
            if process is not None:
                process.stop()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
