# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The conversion of a suite, files and programs together. No FRR, no daemon.

    python3 -m pytest -q tools/conf-merge
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import merge  # noqa: E402

PROGRAM = (
    "def setup_module(mod):\n"
    "    for rname, router in tgen.routers().items():\n"
    "        router.load_config(\n"
    '            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))\n'
    "        )\n"
    "        router.load_config(\n"
    '            TopoRouter.RD_OSPF, os.path.join(CWD, "{}/ospfd.conf".format(rname))\n'
    "        )\n"
)


def suite(tmp_path, program=PROGRAM):
    top = tmp_path / "topotests"
    s = top / "s1"
    for r in ("r1", "r2"):
        (s / r).mkdir(parents=True)
        (s / r / "zebra.conf").write_text(
            "interface lo\n ip address 10.0.0.%s/32\n" % r[1]
        )
    (s / "r1" / "ospfd.conf").write_text("router ospf\n")
    (s / "r2" / "ospfd.conf").write_text("!\n")
    (s / "r2" / "bgpd.conf").write_text("router bgp 1\n")
    (s / "test_s1.py").write_text(program)
    yang = tmp_path / "yang"
    yang.mkdir()
    return top, yang


def tree(top):
    out = {}
    for root, _, files in os.walk(top):
        for f in files:
            p = os.path.join(root, f)
            with open(p) as fh:
                out[os.path.relpath(p, top)] = fh.read()
    return out


def run(top, yang, *extra):
    return merge.main(
        ["--write", "--yang", str(yang), "--report", str(top / ".." / "r.txt")]
        + list(extra)
        + [str(top)]
    )


def test_a_suite_is_converted_and_a_second_run_changes_nothing(tmp_path):
    top, yang = suite(tmp_path)
    assert run(top, yang) == 0
    once = tree(top)
    assert (
        once["s1/r1/frr.conf"]
        == "interface lo\n ip address 10.0.0.1/32\n!\nrouter ospf\n"
    )
    assert once["s1/r2/frr.conf"] == "interface lo\n ip address 10.0.0.2/32\n"
    assert "s1/r1/zebra.conf" not in once and "s1/r2/ospfd.conf" not in once
    # no program loads it: it stays, and the report names it
    assert "s1/r2/bgpd.conf" in once
    assert "left s1/r2/bgpd.conf" in (tmp_path / "r.txt").read_text()
    assert (
        'load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname))'
        in once["s1/test_s1.py"]
    )
    assert 'daemons=["zebra", "ospfd"]' in once["s1/test_s1.py"]
    assert run(top, yang) == 0
    assert tree(top) == once


def test_a_suite_with_a_problem_is_left_whole(tmp_path):
    top, yang = suite(tmp_path, PROGRAM + '    router.run("cat r1/zebra.conf")\n')
    before = tree(top)
    assert run(top, yang) == 0
    assert tree(top) == before
    report = (tmp_path / "r.txt").read_text()
    assert "refused s1" in report and "zebra.conf, which the merge removes" in report


def test_without_write_nothing_changes(tmp_path):
    top, yang = suite(tmp_path)
    before = tree(top)
    assert (
        merge.main(["--yang", str(yang), "--report", str(tmp_path / "r.txt"), str(top)])
        == 0
    )
    assert tree(top) == before
    assert "converted s1: 2 routers, 1 programs" in (tmp_path / "r.txt").read_text()
