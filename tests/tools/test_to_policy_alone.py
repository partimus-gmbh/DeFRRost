# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
tools/bgp-convert/convert.py policy is run after an upgrade, when the modules
and the tables of the route-maps are gone. It brings its own copies of them:
all cases of test_to_policy.py in a tree that has /policy alone. The copies
are complete, load together, and have the places as a commit checks them.
"""

import os
import shutil
import subprocess
import sys

import pytest

SRCDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
YANG = os.path.join(SRCDIR, "yang")
CASES = os.path.join("tests", "tools", "test_to_policy.py")
sys.path.insert(0, os.path.join(SRCDIR, "tools", "bgp-convert"))

import oldformat  # noqa: E402


AGAIN = "write the copies again: tools/bgp-convert/oldformat.py"


def with_policy_alone(top):
    "A tree with the tools and the modules, those of the route-maps gone."
    for name in ("bgp-convert", "vrf-migrate"):
        shutil.copytree(os.path.join(SRCDIR, "tools", name), top / "tools" / name)
    shutil.copytree(YANG, top / "yang")
    for name in oldformat.GONE:
        path = top / "yang" / (name + ".yang")
        if path.exists():
            path.unlink()
    (top / "tests" / "tools").mkdir(parents=True)
    shutil.copy(os.path.join(SRCDIR, CASES), top / CASES)


def test_the_cases_in_a_tree_with_policy_alone(tmp_path):
    with_policy_alone(tmp_path)
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", CASES],
        cwd=tmp_path,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout[-3000:]


def test_the_modules_are_all_there():
    names = {name + ".yang" for name in oldformat.MODULES}
    assert set(os.listdir(oldformat.YANG)) == names


@pytest.mark.skipif(shutil.which("yanglint") is None, reason="no yanglint")
def test_the_modules_load_together():
    paths = []
    for directory in (oldformat.YANG, YANG, os.path.join(YANG, "ietf")):
        paths += ["-p", directory]
    files = [os.path.join(oldformat.YANG, m + ".yang") for m in oldformat.MODULES]
    proc = subprocess.run(
        ["yanglint"] + paths + files,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout
    assert proc.stdout.strip() == ""


def test_the_places_are_the_live_ones():
    "The check at a commit is held to that table and refuses what it refuses."
    with open(oldformat.PLACES, encoding="utf-8") as f:
        copy = f.read()
    with open(oldformat.LIVE_PLACES, encoding="utf-8") as f:
        assert copy == f.read(), AGAIN
