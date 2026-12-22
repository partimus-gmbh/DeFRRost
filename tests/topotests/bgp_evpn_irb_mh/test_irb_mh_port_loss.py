#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf loses its port of the Ethernet segment, see irb_mh_common.py for the
topology. The leaf has hm's MAC as a static entry on that port, because the
other leaf advertises hm too, and the kernel keeps a static entry on a port
without carrier. zebra moves it to the nexthop group of the segment's other
leaf by itself, no setting asks for it, and back when the port returns.

What counts is the traffic of the hosts behind the leaf that lost the port:
h1 and h3 are routed to hm by their leaf, h2 is bridged to it, each in IPv4
and IPv6. Both ways to lose the port are taken: the bond's member goes down,
which takes hm's carrier with it, and the bond itself goes down.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_mh_common import (
    ES_IF,
    HM_IP,
    HM_IP6,
    HM_MAC,
    HOSTS,
    LEAF_MEMBER,
    LEAVES,
    case_config,
    case_config_loads,
    case_convergence,
    check_es,
    check_es_both,
    expect,
    hm_announce,
    mode1_dataplane,
    peer_of,
    ping,
    set_active,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode1_dataplane)


def teardown_module(_mod):
    stop(get_topogen())


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def hm_ports(leaf):
    "The bridge ports of leaf's entries for hm's MAC, with each one's state."
    out = json.loads(leaf.cmd_raises("bridge -j fdb show br bridge"))
    return {
        e["ifname"]: e.get("state", "")
        for e in out
        if e["mac"] == HM_MAC and e.get("master") and e.get("vlan") == 100
    }


def check_hm_port(leaf, port, state=None):
    "leaf's bridge has hm's MAC on port alone, in state when given."
    got = hm_ports(leaf)
    if list(got) != [port] or (state is not None and got[port] != state):
        return "%s: hm's MAC on %s, expected %s %s" % (leaf.name, got, port, state)
    return None


def hosts_reach_hm(tgen, leaf):
    "Every single-homed host of leaf reaches hm, IPv4 and IPv6."
    for name, host in sorted(HOSTS.items()):
        if host["leaf"] != leaf:
            continue
        for dst in (HM_IP, HM_IP6):
            expect(ping, tgen.gears[name], dst)


def test_the_configuration_loads():
    "frr.conf of every router, the YANG section included, loaded without a refusal."
    case_config_loads(_tgen())


def test_evpn_convergence():
    "VTEPs, sessions and the ES on both leaves, leaf1 is the DF."
    case_convergence(_tgen())


def test_config():
    "Mode 1 on both leaves."
    case_config(_tgen(), 1, 2)


@pytest.mark.parametrize("leaf", LEAVES)
@pytest.mark.parametrize("lost", ["member", "bond"])
def test_port_loss(leaf, lost):
    """leaf loses its segment port while hm sends towards it. Its hosts reach
    hm over the other leaf, and over the port again when it is back."""
    tgen = _tgen()
    node = tgen.gears[leaf]
    port = LEAF_MEMBER[leaf] if lost == "member" else ES_IF

    set_active(tgen, leaf)
    hm_announce(tgen)
    hosts_reach_hm(tgen, leaf)
    expect(check_hm_port, node, ES_IF, "static")

    node.cmd_raises("ip link set %s down" % port)
    try:
        expect(check_es, node, up=False)
        set_active(tgen, peer_of(leaf))
        hosts_reach_hm(tgen, leaf)
        expect(check_hm_port, node, "vxlan0")
    finally:
        node.cmd_raises("ip link set %s up" % port)

    expect(check_es_both, tgen, count=60)
    expect(check_hm_port, node, ES_IF)
    set_active(tgen, leaf)
    hm_announce(tgen)
    hosts_reach_hm(tgen, leaf)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
