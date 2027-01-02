#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A VRF is written where it is configuration, never where it is state.

`write terminal` prints configuration, never state: a file it wrote, loaded
back with a replace, is committed unchanged. The router has three VRFs
besides the default one: pvrf is configured and its kernel device exists,
cvrf is configured and the kernel has no device for it, kvrf exists only
in the kernel. Daemons that list the VRFs they know (bgpd, pim6d) run
beside zebra.
"""

import json
import os

import pytest
from lib import topotest
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd, pytest.mark.bgpd, pytest.mark.pim6d]

CWD = os.path.dirname(os.path.realpath(__file__))


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRFs")
    if not topotest.platform_has_pimv6():
        pytest.skip("platform does not support PIMv6")
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for name, table in (("kvrf", 1001), ("pvrf", 1002)):
        r1.net.cmd_raises("ip link add %s type vrf table %d" % (name, table))
        r1.net.cmd_raises("ip link set %s up" % name)
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "bgpd", "pim6d"]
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


def vrf_data(node):
    "mgmtd's running data below /frr-vrf:lib."
    out = node.vtysh_cmd("show mgmt datastore-contents running xpath /frr-vrf:lib json")
    return json.loads(out) if out.strip() else {}


def vrf_names(node):
    tree = vrf_data(node).get("frr-vrf:lib", {})
    return sorted(v["name"] for v in tree.get("vrf", []))


def kernel_vrfs_known(node):
    out = node.vtysh_cmd("show vrf")
    return all(name in out for name in ("kvrf", "pvrf"))


def answers(out):
    return [line.strip() for line in out.splitlines() if "load-answer" in line]


def block(lines, header):
    "The lines of the block that header opens, up to its exit-vrf."
    start = lines.index(header)
    end = lines.index("exit-vrf", start)
    return lines[start + 1 : end]


def test_kernel_vrf_not_written(tgen):
    """A VRF only the kernel has is not configuration: no `vrf kvrf` line.
    The configured VRFs are written, present in the kernel or not."""
    r1 = tgen.gears["r1"]
    ok, _ = topotest.run_and_expect(lambda: kernel_vrfs_known(r1), True, 30, 1)
    assert ok, r1.vtysh_cmd("show vrf")
    assert vrf_names(r1) == ["cvrf", "pvrf"], vrf_data(r1)
    _, lines = write_terminal(r1, "vrf.conf")
    assert "vrf kvrf" not in lines, lines
    assert "vrf pvrf" in lines and "vrf cvrf" in lines, lines


def test_daemon_line_keeps_its_vrf_header(tgen):
    "pim6d's line of pvrf is written inside its `vrf pvrf` block."
    r1 = tgen.gears["r1"]
    _, lines = write_terminal(r1, "vrf-block.conf")
    assert " ipv6 mld watermark-warn 10" in block(lines, "vrf pvrf"), lines


def test_written_file_replaces_unchanged(tgen):
    """The written file, loaded back with a replace, is committed unchanged
    and mgmtd's VRF data stays as it was."""
    r1 = tgen.gears["r1"]
    before = vrf_data(r1)
    path, _ = write_terminal(r1, "vrf-replace.conf")
    rc, out = vtysh_run(r1, "--load-mgmtd-replace -f %s" % path)
    assert rc == 0, out
    assert answers(out) == ["load-answer committed unchanged"], out
    assert vrf_data(r1) == before


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
