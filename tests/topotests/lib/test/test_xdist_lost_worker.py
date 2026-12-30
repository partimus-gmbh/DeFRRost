#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A parallel run ends when one of its workers is killed.

Each case is a pytest run of its own with three workers over small files,
with the plugins that the harness's conftest.py names. No router runs.
"""

import ast
import os
import re
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
TOPOTESTS = os.path.realpath(os.path.join(CWD, "../../"))

FILES = 14
CASES = 3

# The worker that comes to case 1 of file KILL_AT first is killed there, as
# the kernel does it for memory.
KILLED = """
import os, signal, time
import pytest

@pytest.mark.parametrize("n", range(%d))
def test_case(n):
    time.sleep(0.1)
    if %d == int(os.environ["KILL_AT"]) and n == 1 and not os.path.exists("killed"):
        open("killed", "w").close()
        signal.raise_signal(signal.SIGKILL)
"""

SLOW = """
import time

def test_slow():
    time.sleep(%d)
"""


def harness_plugins():
    "The plugins named by pytest_plugins in the harness's conftest.py."
    with open(os.path.join(TOPOTESTS, "conftest.py"), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    for node in tree.body:
        if isinstance(node, ast.Assign) and node.targets[0].id == "pytest_plugins":
            return ast.literal_eval(node.value)
    return []


def run(where, limit, seconds, **env):
    """pytest over the files in where: (exit status, output), None as the
    status when it had not ended after so many seconds."""
    (where / "pytest.ini").write_text("[pytest]\n")
    clean = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST_")}
    clean.update(env, PYTHONPATH=TOPOTESTS)
    command = [sys.executable, "-m", "pytest", "-n", "3", "--dist=loadfile"]
    command += ["-p", "no:cacheprovider", "-o", "lost_worker_limit=%d" % limit]
    for name in harness_plugins():
        command += ["-p", name]
    out = where / "output"
    with open(out, "w", encoding="utf-8") as f:
        p = subprocess.Popen(
            command, cwd=where, env=clean, stdout=f, stderr=subprocess.STDOUT
        )
        try:
            status = p.wait(seconds)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            status = None
    return status, out.read_text(encoding="utf-8")


@pytest.mark.parametrize("kill_at", [2, 8, 10, 11, 12, 13])
def test_every_case_runs_after_a_worker_was_killed(tmp_path, kill_at):
    for i in range(FILES):
        (tmp_path / ("test_f%02d.py" % i)).write_text(KILLED % (CASES, i))

    status, output = run(tmp_path, 600, 60, KILL_AT=str(kill_at))

    assert (tmp_path / "killed").exists(), "no worker was killed\n" + output
    assert status is not None, "the run did not end\n" + output
    assert status == 1, output
    assert "test_f%02d.py::test_case[1]" % kill_at in output, output
    # the killed case has a failure from the kill and its result from the next worker
    assert re.search(r"1 failed, %d passed" % (FILES * CASES), output), output


def test_run_without_results_ends_with_its_reason(tmp_path):
    for i in range(3):
        (tmp_path / ("test_f%02d.py" % i)).write_text(KILLED % (CASES, i))
    (tmp_path / "test_slow.py").write_text(SLOW % 300)

    status, output = run(tmp_path, 5, 60, KILL_AT="0")

    assert (tmp_path / "killed").exists(), "no worker was killed\n" + output
    assert status is not None, "the run did not end\n" + output
    assert status == 2, output
    assert "no result for 5 seconds after a worker was lost (gw" in output, output
    assert re.search(r"without a result: test_slow.py( !)?$", output, re.M), output


def test_slow_case_is_waited_for_while_every_worker_lives(tmp_path):
    (tmp_path / "test_fast.py").write_text(SLOW % 0)
    (tmp_path / "test_slow.py").write_text(SLOW % 8)

    status, output = run(tmp_path, 2, 60)

    assert status == 0, output
    assert "2 passed" in output, output
