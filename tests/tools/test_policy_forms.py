# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
yang/policy/: the modules that name a routing policy, in the form for
/policy. Each is the live module with the bindings changed and nothing
else, and all of them load together.
"""

import os
import shutil
import subprocess
import sys

import pytest

SRCDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
YANG = os.path.join(SRCDIR, "yang")
sys.path.insert(0, os.path.join(SRCDIR, "tools", "bgp-convert"))

import policyforms  # noqa: E402
import yangtree  # noqa: E402

FORMS = os.path.join(YANG, policyforms.FORMS)

# what still names a route-map or a prefix list of frr-filter
OLD = ("frr-route-map", "frr-bgp-policy", "frr-filter:prefix-list")


def tree(directory, module):
    with open(os.path.join(directory, module + ".yang"), encoding="utf-8") as f:
        return yangtree.parse(f.read())


def test_every_module_that_binds_has_its_new_form():
    want = {"frr-filter"}
    for name in os.listdir(YANG):
        if not name.endswith(".yang"):
            continue
        module = name[: -len(".yang")]
        if module.endswith("-route-map") or module == "frr-policy":
            continue
        for _, stmt in yangtree.walk(tree(YANG, module)):
            if policyforms.names_policy(stmt):
                want.add(module)
    # nothing names the one, no daemon loads the other
    want -= {"frr-bgp-filter", "frr-bgp-types"}
    assert want == set(policyforms.MODULES)
    have = {n[: -len(".yang")] for n in os.listdir(FORMS) if n.endswith(".yang")}
    assert have == want


@pytest.mark.parametrize("module", policyforms.MODULES)
def test_only_the_bindings_differ(module):
    want = policyforms.expected(module, tree(YANG, module))
    assert policyforms.differences(module, want, tree(FORMS, module)) == []


def test_a_change_of_the_live_module_is_found():
    live = tree(YANG, "frr-gmp")
    want = policyforms.expected("frr-gmp", live)
    for _, stmt in yangtree.walk(live):
        if stmt.keyword == "default":
            stmt.arg = "7"
            break
    changed = policyforms.expected("frr-gmp", live)
    assert policyforms.differences("frr-gmp", want, want.copy()) == []
    assert len(policyforms.differences("frr-gmp", changed, want)) == 2


@pytest.mark.skipif(shutil.which("yanglint") is None, reason="no yanglint")
def test_the_modules_load_together():
    paths = []
    for directory in (FORMS, YANG, os.path.join(YANG, "ietf")):
        paths += ["-p", directory]
    files = [os.path.join(FORMS, m + ".yang") for m in policyforms.MODULES]
    files.append(os.path.join(YANG, "frr-bgp-bmp.yang"))
    files.append(os.path.join(YANG, "frr-pim-candidate.yang"))
    proc = subprocess.run(
        ["yanglint"] + paths + files,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout
    assert proc.stdout.strip() == ""


@pytest.mark.parametrize("module", policyforms.MODULES)
def test_nothing_names_the_old_modules(module):
    if module == "frr-filter":
        return
    with open(os.path.join(FORMS, module + ".yang"), encoding="utf-8") as f:
        text = f.read()
    assert [old for old in OLD if old in text] == []
