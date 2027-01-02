#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An interface's admin state is written whenever it is configured.

The leaf zebra/enabled has no default: absent means zebra does not manage
the link, true means it brings the link up. r1-eth0 has `no shutdown`
(true), r1-eth1 has `shutdown` (false), r1-eth2 has neither (absent). A
file `write terminal` printed, loaded back with a replace, is committed
unchanged and keeps all three.
"""

import json
import os

import pytest
from lib import topotest
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

EXPECTED = {"r1-eth0": True, "r1-eth1": False, "r1-eth2": None}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen(
        {"s1": ("r1",), "s2": ("r1",), "s3": ("r1",)}, request.module.__name__
    )
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/shutdown.conf"), daemons=["zebra"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def vtysh_run(node, args):
    "vtysh with args on node: its exit status and its output."
    out = node.cmd('vtysh %s 2>&1; echo "rc=$?"' % args)
    lines = out.rstrip().splitlines()
    logger.info("vtysh %s:\n%s", args, out)
    assert lines and lines[-1].startswith("rc="), out
    return int(lines[-1][3:]), "\n".join(lines[:-1])


def write_terminal(node, name):
    "`write terminal` of node into the file name in its log directory."
    rc, out = vtysh_run(node, "-c 'write terminal no-header'")
    assert rc == 0, out
    path = os.path.join(node.gearlogdir, name)
    with open(path, "w") as f:
        f.write(out + "\n")
    return path, out.splitlines()


def interface_data(node):
    "mgmtd's running data below /frr-interface:lib."
    out = node.vtysh_cmd(
        "show mgmt datastore-contents running xpath /frr-interface:lib json"
    )
    return json.loads(out) if out.strip() else {}


def enabled_leaves(node):
    "zebra/enabled of each of r1's three interfaces, None where absent."
    tree = interface_data(node).get("frr-interface:lib", {})
    found = {
        i["name"]: i.get("frr-zebra:zebra", {}).get("enabled")
        for i in tree.get("interface", [])
    }
    return {name: found.get(name) for name in EXPECTED}


def answers(out):
    return [line.strip() for line in out.splitlines() if "load-answer" in line]


def block(lines, header):
    "The lines of the block that header opens, up to its exit."
    start = lines.index(header)
    end = lines.index("exit", start)
    return lines[start + 1 : end]


def test_start_file_sets_the_leaves(tgen):
    r1 = tgen.gears["r1"]
    assert enabled_leaves(r1) == EXPECTED, interface_data(r1)


def test_admin_state_written_when_configured(tgen):
    """`no shutdown` and `shutdown` are written where they are configured,
    neither where the leaf is absent."""
    r1 = tgen.gears["r1"]
    _, lines = write_terminal(r1, "shutdown.conf")
    assert " no shutdown" in block(lines, "interface r1-eth0"), lines
    assert " shutdown" in block(lines, "interface r1-eth1"), lines
    eth2 = block(lines, "interface r1-eth2")
    assert " shutdown" not in eth2 and " no shutdown" not in eth2, lines


def test_written_file_replaces_unchanged(tgen):
    """The written file, loaded back with a replace, is committed unchanged
    and the three leaves stay true, false and absent."""
    r1 = tgen.gears["r1"]
    before = interface_data(r1)
    path, _ = write_terminal(r1, "shutdown-replace.conf")
    rc, out = vtysh_run(r1, "--load-mgmtd-replace -f %s" % path)
    assert rc == 0, out
    assert answers(out) == ["load-answer committed unchanged"], out
    assert enabled_leaves(r1) == EXPECTED, interface_data(r1)
    assert interface_data(r1) == before


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
