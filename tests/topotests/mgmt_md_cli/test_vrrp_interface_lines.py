#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A VRRP group below an interface is no configuration: the gateways of a bridge
domain are the VRRP that FRR runs.

- A line "vrrp N ..." below an interface is refused on a terminal.
- One of them in a file keeps the whole file from loading.
"""

import os

import pytest
from lib import topotest
from lib.mgmt_edit import rejections
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

IFNAME = "r1-eth0"
LINES = [
    "vrrp 5",
    "vrrp 5 version 3",
    "vrrp 5 shutdown",
    "vrrp 5 priority 200",
    "vrrp 5 advertisement-interval 1500",
    "vrrp 5 ip 10.0.2.16",
    "vrrp 5 ipv6 2001:db8::16",
    "vrrp 5 preempt",
    "vrrp 5 checksum-with-ipv4-pseudoheader",
    "no vrrp 5",
]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "vrrpd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def running(node):
    return node.vtysh_cmd("show running-config")


@pytest.mark.parametrize("line", LINES)
def test_line_is_refused(tgen, line):
    "vtysh and mgmtd know no such command, nothing of it is configured."
    r1 = tgen.gears["r1"]
    _, out, err = r1.net.cmd_status(
        "vtysh -c 'configure terminal' -c 'interface %s' -c '%s'" % (IFNAME, line),
        warn=False,
    )
    assert any("Unknown command" in l for l in rejections(out + err)), (line, out, err)
    assert "vrrp 5" not in running(r1), running(r1)
    assert r1.vtysh_cmd("show vrrp json", isjson=True) == []


def test_line_keeps_the_file_from_loading(tgen):
    """A file with one group below an interface is refused as a whole: the
    affinity map in front of it is not configured. Without the line it loads."""
    r1 = tgen.gears["r1"]
    text = (
        "affinity-map lines bit-position 7\ninterface %s\n description lines\n%sexit\n"
    )
    has_map = lambda: "affinity-map lines bit-position 7" in running(r1)
    for line, loads in ((" vrrp 5 ip 10.0.2.16\n", False), ("", True)):
        fname = topotest.get_file(text % (IFNAME, line))
        try:
            status, out, err = r1.net.cmd_status("vtysh -f " + fname, warn=False)
        finally:
            os.unlink(fname)
        assert (status == 0) == loads, "vtysh -f exited %d:\n%s%s" % (status, out, err)
        if not loads:
            assert "vrrp 5" in out + err or "line=4" in out + err, out + err
        _, got = topotest.run_and_expect(has_map, loads, count=10, wait=1)
        assert got == loads, running(r1)
        assert ("description lines" in running(r1)) == loads, running(r1)


if __name__ == "__main__":
    pytest.main(["-s"])
