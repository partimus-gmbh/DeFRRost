#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A debug line FRR writes is a command vtysh reads.

pim6d writes a line for each debug it has on. With `debug pimv6` on, the
dry run of what `write terminal` printed accepts every line.
"""

import os

import pytest
from lib import topotest
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd, pytest.mark.pim6d]

CWD = os.path.dirname(os.path.realpath(__file__))


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_pimv6():
        pytest.skip("platform does not support PIMv6")
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/debug.conf"), daemons=["zebra", "pim6d"]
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


def test_pim6_debug_lines_load(tgen):
    """Every debug line pim6d writes for `debug pimv6` is a command vtysh
    knows: the dry run of the written file accepts all of it."""
    r1 = tgen.gears["r1"]
    rc, out = vtysh_run(r1, "-c 'debug pimv6'")
    assert rc == 0, out
    rc, out = vtysh_run(r1, "-c 'write terminal no-header'")
    assert rc == 0, out
    assert "debug pimv6 events" in out.splitlines(), out
    path = os.path.join(r1.gearlogdir, "pim6-debug.conf")
    with open(path, "w") as f:
        f.write(out + "\n")
    rc, out = vtysh_run(r1, "-C -f %s" % path)
    assert rc == 0, out
    assert "Unknown command" not in out, out


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
