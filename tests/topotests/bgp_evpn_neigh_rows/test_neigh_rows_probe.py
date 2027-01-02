#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A host that the kernel asks again, on a leaf with an Ethernet segment.

The topology and the configuration are those of bgp_evpn_irb_mh in its second
mode, see test_neigh_rows_svi.py. h1 is behind leaf1 alone. An address of its
own is given to its MAC on leaf1's vlan100: nobody answers for it, so the row
stays in each state for as long as the test looks.

- While the kernel asks the host (NUD_PROBE), leaf2 keeps its route. The host
  was there a moment ago, and it is known soon whether it still is.
- When the kernel has asked and nobody answered, leaf2 loses the route.
- A row that is stale is not announced on such a leaf, and neither is one whose
  host is asked without having answered since.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_mh"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_mh_common import (
    case_config,
    case_convergence,
    expect,
    mode2_dataplane,
    ping,
    start,
    vip,
)
from irb_edge_common import host_mac
from neigh_rows_common import check_rows, holds, kind, rows

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the bridge domain of h1
VNI = 200
SVI = "vlan%d" % VNI
ADDRESSES = {"ipv4": "10.0.200.77", "ipv6": "2001:db8:200::77"}


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode2_dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def set_state(tgen, ip, state):
    "The row of ip on leaf1's SVI, with h1's MAC, is put into the state."
    leaf = tgen.gears["leaf1"]
    leaf.cmd_raises(
        "ip neigh replace %s lladdr %s dev %s nud %s"
        % (ip, host_mac(tgen.gears["h1"]), SVI, state)
    )
    found = rows(leaf, SVI)[ip]["state"]
    assert found == state.upper(), "%s is %s" % (ip, found)


def check_remote(tgen, ip):
    "leaf2 has the host by leaf1's route."
    want = {ip: ("remote", host_mac(tgen.gears["h1"]))}
    return check_rows(tgen.gears["leaf2"], want, SVI)


def check_not_remote(tgen, ip):
    row = rows(tgen.gears["leaf2"], SVI).get(ip)
    return "leaf2 has %s: %s" % (ip, row) if kind(row) == "remote" else None


def set_probes(tgen, family, count):
    "The kernel asks so often, once a second, before it gives a host up."
    tgen.gears["leaf1"].cmd_raises(
        "sysctl -w net.%s.neigh.%s.ucast_solicit=%d" % (family, SVI, count)
    )


def test_convergence():
    tgen = get_topogen()
    case_convergence(tgen)
    case_config(tgen, 2, 0)
    expect(ping, tgen.gears["h1"], vip(VNI))
    for family in ADDRESSES:
        set_probes(tgen, family, 120)


@pytest.mark.parametrize("family", ADDRESSES)
def test_host_is_asked_again(family):
    "It answered before: its route stays while the kernel asks it."
    tgen = get_topogen()
    ip = ADDRESSES[family]
    set_state(tgen, ip, "reachable")
    expect(check_remote, tgen, ip)
    set_state(tgen, ip, "probe")
    wrong = holds(check_remote, tgen, ip)
    assert wrong is None, wrong
    found = rows(tgen.gears["leaf1"], SVI)[ip]["state"]
    assert found == "PROBE", "the kernel is through with asking: %s" % found


@pytest.mark.parametrize("family", ADDRESSES)
def test_stale_host_is_asked(family):
    "It has not answered for a while: no route, until it does."
    tgen = get_topogen()
    ip = ADDRESSES[family]
    set_state(tgen, ip, "reachable")
    expect(check_remote, tgen, ip)
    set_state(tgen, ip, "stale")
    expect(check_not_remote, tgen, ip)
    set_state(tgen, ip, "probe")
    wrong = holds(check_not_remote, tgen, ip)
    assert wrong is None, wrong
    set_state(tgen, ip, "reachable")
    expect(check_remote, tgen, ip)


@pytest.mark.parametrize("family", ADDRESSES)
def test_host_is_gone(family):
    "Nobody answers what the kernel asks: the route ends with the last question."
    tgen = get_topogen()
    ip = ADDRESSES[family]
    set_probes(tgen, family, 3)
    set_state(tgen, ip, "reachable")
    expect(check_remote, tgen, ip)
    set_state(tgen, ip, "probe")
    topotest.expect_within(
        functools.partial(check_not_remote, tgen, ip), None, 15, wait=0.2
    )
    found = rows(tgen.gears["leaf1"], SVI).get(ip, {}).get("state", "FAILED")
    assert found == "FAILED", "the kernel still asks: %s" % found


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
