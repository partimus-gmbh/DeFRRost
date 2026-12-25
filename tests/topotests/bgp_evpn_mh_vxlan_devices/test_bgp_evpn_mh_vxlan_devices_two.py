#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A VLAN-aware bridge with two VXLAN devices in external mode, and an all-active
Ethernet segment whose port has VLANs of both. Each frame of the overlay's
broadcast comes to the segment's host once, and its own ones do not come back:
at rest, once a VLAN is on the other device, and once a device was made anew.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.evpn import evpn_zebra_es  # noqa: E402
from lib.mgmt_edit import config_loads_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import (  # noqa: E402
    DF,
    ES_LEAVES,
    ESI,
    HM_MEMBER,
    LEAVES,
    VNIS,
    add_external,
    converged,
    device,
    filter_is,
    give_vni,
    running,
    start,
    stop,
    take_vni,
)
from irb_edge_common import expect  # noqa: E402
from mh_df_common import (  # noqa: E402
    BROADCAST,
    BUM,
    FRAMES,
    assert_copies,
    copies,
    mac_of,
    send_frames,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

each_vni = pytest.mark.parametrize("vni", VNIS)
each_kind = pytest.mark.parametrize("kind", sorted(BUM))
each_leaf = pytest.mark.parametrize("leaf", ES_LEAVES)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")


def teardown_module(_mod):
    stop()


def _host(leaf, vni):
    host = "h" + leaf[len("leaf") :]
    return host, "%s-eth%d" % (host, VNIS.index(vni))


def _hm(leaf, vni):
    return "hm", "%s.%d" % (HM_MEMBER[leaf], vni)


def _through(vni, source, dst, hosts):
    """Frames to dst from the point source, that every point of hosts gets once.
    Gives how many copies of each hm had through each leaf."""
    points = [_hm(leaf, vni) for leaf in ES_LEAVES]
    got = send_frames(running(), source[0], source[1], dst, points + hosts, hosts)
    for point in hosts:
        assert_copies(got, [point], 1, "VNI %d from %s, at %s" % (vni, source, point))
    return {leaf: copies(got, [_hm(leaf, vni)]) for leaf in ES_LEAVES}


def _once(leaf):
    return {name: [int(name == leaf)] * FRAMES for name in ES_LEAVES}


def _others(vni, but=None):
    return [_host(leaf, vni) for leaf in LEAVES if leaf != but]


def remote_once(vni, kind="broadcast"):
    got = _through(vni, _host("leaf3", vni), BUM[kind], _others(vni, "leaf3"))
    assert got == _once(DF), "%s in VNI %d from leaf3: hm had %s" % (kind, vni, got)


def peer_once(vni, leaf, kind="broadcast"):
    got = _through(vni, _host(leaf, vni), BUM[kind], _others(vni, leaf))
    assert got == _once(leaf), "%s in VNI %d from %s: hm had %s" % (
        kind,
        vni,
        leaf,
        got,
    )


def own_not_back(vni, leaf):
    got = _through(vni, _hm(leaf, vni), BROADCAST, _others(vni))
    assert got == _once(None), "VNI %d: hm had its own frames back: %s" % (vni, got)


def all_once(vni):
    "The four ways of a broadcast to hm: once, once, once and not at all."
    remote_once(vni)
    for leaf in ES_LEAVES:
        peer_once(vni, leaf)
        own_not_back(vni, leaf)


def enforced(tgen):
    "Both leaves say so of both devices."
    for name in ES_LEAVES:
        filter_is(tgen.gears[name], ("enforced", None))
        es = evpn_zebra_es(tgen.gears[name], ESI)
        devices = {d.get("name") for d in es["bumFilter"]["devices"]}
        assert {device(vni) for vni in VNIS} <= devices, es["bumFilter"]


def test_convergence():
    "The configuration loads, each device floods its VNI, both leaves filter."
    tgen = running()
    for name in LEAVES:
        config_loads_ok(tgen.gears[name])
    converged(tgen)
    enforced(tgen)


@each_kind
@each_vni
def test_remote_once(vni, kind):
    "BUM from behind leaf3 reaches hm once, through the forwarder."
    remote_once(vni, kind)


@each_kind
@each_leaf
@each_vni
def test_peer_once(vni, leaf, kind):
    "BUM from a host at a leaf of the segment reaches hm once, through that leaf."
    peer_once(vni, leaf, kind)


@each_leaf
@each_vni
def test_own_not_back(vni, leaf):
    "What hm sends through a leaf does not come back through the other."
    own_not_back(vni, leaf)


@each_vni
def test_known_unicast(vni):
    "Unicast from behind leaf3 to hm arrives once."
    tgen = running()
    source = _hm("leaf1", vni)
    mac = mac_of(tgen.gears["hm"], source[1])
    own_not_back(vni, "leaf1")

    def _known():
        fdb = tgen.gears["leaf3"].cmd_raises("bridge -j fdb show dev %s" % device(vni))
        return None if mac in [e.get("mac") for e in json.loads(fdb)] else fdb

    expect(_known)
    got = _through(vni, _host("leaf3", vni), mac, [])
    count = [sum(n) for n in zip(*got.values())]
    assert count == [1] * FRAMES, "unicast to hm in VNI %d: %s" % (vni, got)


@each_leaf
def test_a_vlan_changes_the_device(leaf):
    "VLAN 200 goes from its device to the other one, which has both then, and back."
    tgen = running()
    converged(tgen)
    node = tgen.gears[leaf]
    moved = {(leaf, 200): device(100)}
    take_vni(node, device(200), 200)
    give_vni(node, device(100), 200)
    try:
        converged(tgen, moved=moved)
        enforced(tgen)
        for vni in VNIS:
            all_once(vni)
    finally:
        take_vni(node, device(100), 200)
        give_vni(node, device(200), 200)
    converged(tgen)
    enforced(tgen)
    for vni in VNIS:
        all_once(vni)


@each_leaf
def test_a_device_is_made_anew(leaf):
    "While one device is gone the VLAN of the other goes on, then both do."
    tgen = running()
    converged(tgen)
    node = tgen.gears[leaf]
    node.cmd_raises("ip link del %s" % device(200))
    try:
        filter_is(node, ("enforced", None))
        converged(tgen, vnis=(100,))
        all_once(100)
    finally:
        add_external(node, device(200))
        give_vni(node, device(200), 200)
    converged(tgen)
    enforced(tgen)
    for vni in VNIS:
        all_once(vni)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
