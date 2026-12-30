# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
tools/bgp-convert/convert.py policy is run after an upgrade, when the modules
and the tables of the route-maps are gone. It brings its own copies of them:
all cases of test_to_policy.py in a tree that has /policy alone, and the
copies beside what they are copies of while that is there.
"""

import json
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
import policyforms  # noqa: E402


AGAIN = "write the copies again: tools/bgp-convert/oldformat.py"


def with_policy_alone(top):
    "A tree with the tools and the modules, those of the route-maps gone."
    for name in ("bgp-convert", "vrf-migrate"):
        shutil.copytree(os.path.join(SRCDIR, "tools", name), top / "tools" / name)
    shutil.copytree(YANG, top / "yang")
    forms = top / "yang" / "policy"
    if forms.is_dir():
        for new in forms.iterdir():
            new.replace(top / "yang" / new.name)
        forms.rmdir()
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


@pytest.mark.parametrize("module", oldformat.MODULES)
def test_a_module_is_the_live_one(module):
    if not os.path.isdir(os.path.join(YANG, policyforms.FORMS)):
        pytest.skip("the live modules have the new form")
    assert text_of(oldformat.YANG, module) == text_of(YANG, module), AGAIN


def text_of(directory, module):
    with open(os.path.join(directory, module + ".yang"), encoding="utf-8") as f:
        return f.read()


def test_the_modules_are_all_that_differ():
    names = {name + ".yang" for name in oldformat.MODULES}
    assert set(os.listdir(oldformat.YANG)) == names


def test_the_clauses_are_the_live_ones():
    if not os.path.exists(oldformat.LIVE_CLAUSES):
        pytest.skip("the table of the clauses is gone")
    live = oldformat.read_clauses(oldformat.LIVE_CLAUSES)
    assert live["clauses"] and live["contexts"]
    with open(oldformat.CLAUSES, encoding="utf-8") as f:
        assert json.load(f) == live, AGAIN


def test_the_places_are_the_live_ones():
    "The check at a commit is held to that table and refuses what it refuses."
    with open(oldformat.PLACES, encoding="utf-8") as f:
        copy = f.read()
    with open(oldformat.LIVE_PLACES, encoding="utf-8") as f:
        assert copy == f.read(), AGAIN
