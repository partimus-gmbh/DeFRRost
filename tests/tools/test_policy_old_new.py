# SPDX-License-Identifier: GPL-2.0-or-later
#
# The route-maps that the daemons run routes through, old against new: the
# table is the one that its generator writes, and the route-maps of the
# topotests say the same after the conversion.
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import glob
import os
import re
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.realpath(__file__))
TESTS = os.path.dirname(HERE)
GENERATOR = os.path.join(HERE, "policy_old_new.py")

PROGRAMS = [
    "bgpd/test_bgp_policy_old_new",
    "zebra/test_zebra_policy_old_new",
    "ospfd/test_ospf_policy_old_new",
    "ospf6d/test_ospf6_policy_old_new",
    "isisd/test_isis_policy_old_new",
    "pimd/test_pim_policy_old_new",
    "pimd/test_pim6_policy_old_new",
]


def generated(*args):
    command = [sys.executable, GENERATOR] + list(args)
    return subprocess.run(command, stdout=subprocess.PIPE, check=True).stdout.decode()


def test_the_table_is_the_generated_one():
    with open(os.path.join(TESTS, "lib", "test_policy_old_new.tbl")) as f:
        assert f.read() == generated(), "write it again: tests/tools/policy_old_new.py"


def test_every_clause_has_a_case():
    "But for those that have no word in /policy, and the bases of all others."
    nowhere = {
        "evpn-default-route",
        "evpn-vni",
        "ipv4-next-hop-prefix-length",
        "match-script",
        "probability",
        "rmap-match-type",
        "rmap-set-type",
    }
    clauses = set()
    for path in glob.glob(os.path.join(TESTS, "..", "yang", "frr*-route-map.yang")):
        with open(path) as f:
            clauses.update(re.findall(r"^\s*identity ([\w-]+)", f.read(), re.M))
    with open(os.path.join(TESTS, "lib", "test_policy_old_new.tbl")) as f:
        text = f.read()
    assert {c for c in clauses if ':%s"' % c not in text} == nowhere


@pytest.fixture(scope="module")
def stored(tmp_path_factory):
    "The route-maps of the files that the converter takes, at their places."
    files = []
    for path in glob.glob(
        os.path.join(TESTS, "topotests", "**", "*.conf"), recursive=True
    ):
        with open(path, encoding="utf-8", errors="replace") as f:
            if '"frr-route-map:lib"' in f.read():
                files.append(path)
    if not files:
        pytest.skip("the files of the topotests are not there")
    table = tmp_path_factory.mktemp("policy") / "stored.tbl"
    table.write_text(generated(*sorted(files)))
    return table


@pytest.mark.parametrize("program", PROGRAMS)
def test_the_route_maps_of_the_topotests(program, stored):
    # where the programs are built, which is the working directory of make check
    path = os.path.join(os.getcwd(), program)
    if not os.path.exists(path):
        pytest.skip("%s is not built" % program)
    run = subprocess.run(
        [path],
        cwd=os.path.dirname(path),
        env=dict(os.environ, POLICY_OLD_NEW_TBL=str(stored)),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    assert run.returncode == 0, run.stdout.decode(errors="replace")[-4000:]
