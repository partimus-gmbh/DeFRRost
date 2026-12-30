# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The helpers of a suite are imported by their bare name, and a process that runs
two suites has one module of a name. Two suites with different helpers of one
name: the second gets the helper of the first, its files are not collected or it
asks something else than it says.
"""

import ast
import os

TOPOTESTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
# no suites: packages of their own
NOT_SUITES = ("lib", "munet", "mutest")


def imported(path):
    "The first names of what a file imports, wherever it does."
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names.add(node.module.split(".")[0])
    return names


def helpers(suite):
    "{name: content} of the files of a suite that its files import."
    files = [f for f in os.listdir(suite) if f.endswith(".py")]
    names = set()
    for name in files:
        names |= imported(os.path.join(suite, name))
    out = {}
    for name in names:
        if name + ".py" in files:
            with open(os.path.join(suite, name + ".py"), encoding="utf-8") as f:
                out[name] = f.read()
    return out


def test_no_two_suites_have_different_helpers_of_one_name():
    seen = {}
    twice = []
    for name in sorted(os.listdir(TOPOTESTS)):
        suite = os.path.join(TOPOTESTS, name)
        if name in NOT_SUITES or not os.path.isdir(suite):
            continue
        for helper, content in helpers(suite).items():
            first, before = seen.setdefault(helper, (name, content))
            if before != content:
                twice.append("%s.py of %s and of %s" % (helper, first, name))
    assert not twice
