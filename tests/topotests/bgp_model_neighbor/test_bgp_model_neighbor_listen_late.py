#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A -l address of the default VRF that is absent when a view asks for the
listener of that VRF, in a model bgpd. r1's bgpd (--model) listens on
-l 192.0.2.1 -l 198.51.100.1. r1-eth0 has 192.0.2.1 from its frr.conf,
198.51.100.1 comes later. r2 (classic, AS 65002) reaches r1 at
198.51.100.1 from 198.51.100.2, and r1's view has r2 as a passive neighbor:
the session comes up only through a listener of 198.51.100.1.

- The view alone: no listener, bgpd runs.
- The view's first neighbor while 198.51.100.1 is absent: bgpd stays up,
  it listens on 192.0.2.1 alone, r2 is not up.
- 198.51.100.1 added to r1-eth0: r1 listens on it, r2 comes up.
- Restored: the view, the address and r2's instance are removed, and the
  listener of the default VRF closes with the view's last neighbor.
- A file load (vtysh -f) whose YANG section gives the view its first
  neighbor while 198.51.100.1 is absent: bgpd stays up. The section is
  applied right after the text part, while bgpd's timer of the file runs.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from neighbor_lib import (
    R1,
    TOP,
    backend,
    classic,
    commit,
    established,
    loads_ok,
    neighbor,
    wait_for,
)
from view_lib import remove_view, view, view_neighbor

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

LATE = "198.51.100.1"
R2_LATE = "198.51.100.2"
LISTEN = "--model -l %s -l %s" % (R1, LATE)
VIEW = "late"
NEIGHBOR = {
    "address": R2_LATE,
    "remote-as": 65002,
    "transport": {"passive-mode": True},
}


@pytest.fixture(scope="module")
def tgen(request):
    """r1 with bgpd --model on the two -l addresses, r2 with a classic bgpd
    and 198.51.100.2 beside its address of frr.conf."""
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", LISTEN)])
    tgen.gears["r2"].load_frr_config(extra_daemons=["bgpd"])
    tgen.start_router()
    tgen.gears["r2"].cmd_raises("ip addr add %s/24 dev r2-eth0" % R2_LATE)
    yield tgen
    tgen.stop_topology()


def listeners(router):
    """The addresses of router's listen sockets (show bgp listeners: name,
    fd, address), one entry per socket. The topology has no VRF: each one
    is of the default VRF. A show without its header fails the test."""
    out = router.vtysh_cmd("show bgp listeners")
    assert "Name" in out and "Address" in out, "show bgp listeners: %r" % out
    found = []
    for line in out.splitlines():
        words = line.split()
        if len(words) == 3 and words[1].isdigit():
            found.append(words[2])
    return sorted(found)


def listens(router, want):
    "A check: router's listen sockets are on the addresses want, one each."

    def check():
        got = listeners(router)
        if got == sorted(want):
            return None
        return "%s listens on %s, not %s" % (router.name, got, sorted(want))

    return check


def view_runs(router):
    "A check: bgpd of router answers for the view with its AS."

    def check():
        out = router.vtysh_cmd("show bgp view %s ipv4 unicast json" % VIEW)
        try:
            reply = json.loads(out)
        except ValueError:
            return "%s: no answer for the view %s: %r" % (router.name, VIEW, out)
        if reply.get("vrfName") == VIEW and reply.get("localAS") == 65001:
            return None
        return "%s: no answer for the view %s: %r" % (router.name, VIEW, out)

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_a_view_alone_listens_nowhere(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s timers connect 1\n" % (LATE, LATE),
    )
    commit(r1, {"view": [view(VIEW, 65001)]})
    wait_for(view_runs(r1), "the view did not come")
    wait_for(listens(r1, []), "a view alone has a listener")


def test_an_absent_address_leaves_bgpd_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"view": [view(VIEW, 65001, neighbor=[NEIGHBOR])]})
    wait_for(listens(r1, [R1]), "r1 did not listen on the address it has")
    wait_for(backend(r1), "bgpd ended at the view's first neighbor")
    wait_for(view_runs(r1), "bgpd does not answer for the view")
    assert view_neighbor(r1, R2_LATE, VIEW), "the view has no neighbor %s" % R2_LATE
    got = neighbor(r2, LATE)
    assert got, "r2 has no neighbor %s" % LATE
    assert got.get("bgpState") != "Established", got.get("bgpState")


def test_the_returning_address_is_served(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip addr add %s/24 dev r1-eth0" % LATE)
    wait_for(listens(r1, [R1, LATE]), "r1 did not listen on the returning address")
    wait_for(established(r2, LATE), "r2 did not reach the view at the address")


def test_restored(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    remove_view(r1, "/neighbor[address='%s']" % R2_LATE, name=VIEW)
    wait_for(listens(r1, []), "the view's last neighbor did not close the listener")
    remove_view(r1, name=VIEW)
    r1.cmd_raises("ip addr del %s/24 dev r1-eth0" % LATE)
    classic(r2, "no router bgp 65002\n")
    wait_for(backend(r1), "bgpd is no backend of mgmtd")


def test_a_file_load_leaves_bgpd_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, {"view": [view(VIEW, 65001)]})
    wait_for(view_runs(r1), "the view did not come")
    wait_for(listens(r1, []), "a view alone has a listener")
    section = {TOP[1:]: {"view": [view(VIEW, 65001, neighbor=[NEIGHBOR])]}}
    path = "/etc/frr/late.conf"
    write_daemon_file(
        r1, path, "!\nyang-config json\n" + json.dumps(section, indent=2) + "\n"
    )
    status, out, err = r1.net.cmd_status("vtysh -f " + path, warn=False)
    assert status == 0, "vtysh -f %s: %s %s" % (path, out, err)
    wait_for(listens(r1, [R1]), "r1 did not listen on the address it has")
    wait_for(view_runs(r1), "bgpd does not answer for the view")
    assert view_neighbor(r1, R2_LATE, VIEW), "the view has no neighbor %s" % R2_LATE
    remove_view(r1, name=VIEW)
    wait_for(listens(r1, []), "the view's removal did not close the listener")
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
