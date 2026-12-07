#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Mode 2 IRB (unique-on-interface svi with unique addresses, the anycast set
on macvlans, unsolicited-neighbor-learning disable) with a multihomed host,
see irb_mh_common.py for the topology.

A leaf resolves hm from its unique MAC and address. When hm sends towards
the peer, the reply reaches the peer addressed to the requester's unique
MAC and the peer forwards it over VXLAN, so the requester learns hm
itself although its own segment link never saw the reply. Leaf-initiated
pings work whichever member hm uses, and must be lossless.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_mh_common import (
    LEAVES,
    MEM_IRB,
    ROUTED,
    VNIS,
    VPLS,
    bd,
    case_bond_down,
    case_bum,
    case_config,
    case_config_loads,
    case_convergence,
    case_data_plane,
    case_hm_gateway,
    case_member_down,
    case_reply_local,
    case_reply_on_peer,
    check_host_route,
    check_irb,
    check_learning,
    check_mem,
    check_sets,
    check_zebra_host,
    edit_ok,
    expect,
    irb_entries,
    leaf_ping,
    loss_probe,
    mode2_dataplane,
    neigh_uptime,
    vip,
    peer_of,
    report_dups,
    set_leaf,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

MODE = 2


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode2_dataplane)


def teardown_module(_mod):
    stop(get_topogen())


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def test_the_configuration_loads():
    "frr.conf of every router, the YANG section included, loaded without a refusal."
    case_config_loads(_tgen())


def test_evpn_convergence():
    "VTEPs, sessions and the ES on both leaves, leaf1 is the DF."
    case_convergence(_tgen())


def test_config():
    """Mode 2 on both leaves: the unique and the anycast routes of both VNIs
    from both leaves, unsolicited learning off (0)."""
    case_config(_tgen(), MODE, 0)


@pytest.mark.parametrize("leaf", LEAVES)
def test_hm_resolves_gateway(leaf):
    """hm resolves the IPv4 gateway to 00:00:5e:00:01:01 and the IPv6 one to
    00:00:5e:00:02:01 through either member."""
    case_hm_gateway(_tgen(), MODE, leaf)


def _reply_on_peer(tgen, requester, family, what):
    target = case_reply_on_peer(tgen, MODE, requester, family)
    expect(check_zebra_host, tgen.gears[requester], 100, target, active=True)
    expect(check_host_route, tgen, requester, 100, target)
    expect(check_zebra_host, tgen.gears[peer_of(requester)], 100, target)
    expect(leaf_ping, tgen.gears[requester], target)
    assert loss_probe(tgen, ROUTED[requester], target, what) == 0


@pytest.mark.parametrize("family", ("ipv4", "ipv6"))
@pytest.mark.parametrize("requester", LEAVES)
def test_resolve_reply_on_peer(requester, family):
    """requester resolves hm, hm's reply goes to requester's unique MAC
    through the peer's member, and the peer forwards it. The requester
    learns hm itself and advertises it with the ESI, the peer syncs it.
    The requester's own pings and its routed host's pings get through
    without loss. The non-DF leaf2 resolves as well as the DF."""
    _reply_on_peer(_tgen(), requester, family, "mode 2 reply on peer")


@pytest.mark.parametrize("family", ("ipv4", "ipv6"))
@pytest.mark.parametrize("requester", LEAVES)
def test_resolve_reply_local(requester, family):
    "The same with hm sending towards the requester."
    case_reply_local(_tgen(), MODE, requester, family)


@pytest.mark.parametrize("leaf", LEAVES)
def test_data_plane(leaf):
    "Single-homed hosts reach hm through either member, IPv4 and IPv6."
    case_data_plane(_tgen(), leaf)


def test_bum_duplicates():
    "Duplicate delivery of BUM onto the ES is reported."
    case_bum(_tgen(), "mode 2")


def test_es_member_down():
    "leaf1's ES member down and up again."
    case_member_down(_tgen(), MODE, leaf_pings=True)


def test_es_bond_down():
    "leaf2's ES bond down and up again."
    case_bond_down(_tgen(), MODE, leaf_pings=True)


def _learning(tgen, value):
    for leaf in LEAVES:
        for vni in VNIS:
            set_leaf(tgen.gears[leaf], vni, "irb/unsolicited-neighbor-learning", value)


def _unchanged(tgen):
    expect(check_irb, tgen, MODE)
    expect(check_sets, tgen, MODE)
    for leaf in LEAVES:
        expect(check_mem, tgen.gears[leaf], MEM_IRB, irb_entries(MODE))


def test_learning_toggle():
    """Learning enabled, disabled and unset in mode 2: the knobs follow
    (unset leaves the kernel alone), the IRB routes and entries never
    change, and a resolution through the peer works in every state."""
    tgen = _tgen()
    for value, knob in (("enable", 2), ("disable", 0), ("enable", 2)):
        _learning(tgen, value)
        for leaf in LEAVES:
            expect(check_learning, tgen.gears[leaf], knob)
        _unchanged(tgen)
        _reply_on_peer(tgen, "leaf2", "ipv4", "mode 2 learning %s" % value)
    for leaf in LEAVES:
        for vni in VNIS:
            edit_ok(
                tgen.gears[leaf],
                "remove",
                VPLS.format(bd(vni)) + "/irb/unsolicited-neighbor-learning",
            )
    for leaf in LEAVES:
        expect(check_learning, tgen.gears[leaf], 2)
    _unchanged(tgen)
    _reply_on_peer(tgen, "leaf1", "ipv6", "mode 2 learning unset")
    _learning(tgen, "disable")
    for leaf in LEAVES:
        expect(check_learning, tgen.gears[leaf], 0)


def test_report_duplicates():
    "Turn the duplicates the pings saw into a warning."
    _tgen()
    report_dups("mode 2")


def test_vxlan_port_notification_keeps_irb():
    """A bridge port flag of vxlan0 set to the value it has (learning off)
    changes nothing, so zebra must keep its IRB entries: the anycast
    neighbor entry of leaf1 is not created anew. Last in the module, a
    failure stops the module."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]

    def aged():
        up = neigh_uptime(leaf1, 100, vip(100))
        return None if up is not None and up >= 3 else "uptime %s" % up

    expect(aged)
    before = neigh_uptime(leaf1, 100, vip(100))
    leaf1.cmd_raises("bridge link set dev vxlan0 learning off")

    def recreated():
        up = neigh_uptime(leaf1, 100, vip(100))
        return None if up is None or up < before else "kept, uptime %s" % up

    _, result = topotest.run_and_expect(recreated, None, count=8, wait=1)
    assert result is not None, "leaf1 created its IRB entries anew"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
