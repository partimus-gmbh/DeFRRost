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

import os
import shutil
import subprocess
import sys

SRCDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
YANG = os.path.join(SRCDIR, "yang")
CASES = os.path.join("tests", "tools", "test_to_policy.py")
GONE = (
    "frr-bgp-policy",
    "frr-bgp-route-map",
    "frr-ospf-route-map",
    "frr-ospf6-route-map",
    "frr-pim-route-map",
    "frr-route-map",
    "frr-zebra-route-map",
)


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
    for name in GONE:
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
