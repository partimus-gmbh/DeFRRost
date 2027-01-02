#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Mode 1 IRB (the anycast set on the SVI, no unique addresses,
unsolicited-neighbor-learning enable) with a multihomed host, see
irb_mh_common.py for the topology.

A leaf resolves hm with the shared MAC as source, so hm's reply goes to
whichever leaf hm sends on, and that may be the peer. The peer then
learns hm from an ARP reply or NA it never asked for, advertises it with
the ESI, and the asking leaf installs hm through the EVPN-MH sync path.
Both leaves keep advertising their IRB routes whatever the segment does.

A leaf's own ping to hm is sent from the anycast address, so it only gets
an answer while hm sends towards that leaf: otherwise the echo reply ends
at the peer, which owns the same address. That is the nature of anycast
without unique addresses, so leaf-initiated pings are only asserted in
that case. Hosts routed by a leaf are asserted in every case.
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
    ROUTED,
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
    check_zebra_host,
    expect,
    loss_probe,
    mode1_dataplane,
    peer_of,
    report_dups,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

MODE = 1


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


def test_the_configuration_loads():
    "frr.conf of every router, the YANG section included, loaded without a refusal."
    case_config_loads(_tgen())


def test_evpn_convergence():
    "VTEPs, sessions and the ES on both leaves, leaf1 is the DF."
    case_convergence(_tgen())


def test_config():
    """Mode 1 on both leaves: the shared MAC with IPv4, IPv6 and link-local
    on both VNIs from both leaves, unsolicited learning on (2)."""
    case_config(_tgen(), MODE, 2)


@pytest.mark.parametrize("leaf", LEAVES)
def test_hm_resolves_gateway(leaf):
    "hm resolves both gateways to the shared MAC through either member."
    case_hm_gateway(_tgen(), MODE, leaf)


@pytest.mark.parametrize("family", ("ipv4", "ipv6"))
@pytest.mark.parametrize("requester", LEAVES)
def test_resolve_reply_on_peer(requester, family):
    """requester resolves hm, hm's reply goes to the shared MAC through the
    peer's member. The peer learns hm unsolicited and advertises it with
    the ESI, the requester installs it from that route (sync path). The
    host routed by the requester then reaches hm. The non-DF leaf2
    resolves as well as the DF.

    Loss of the routed host's pings is reported, not failed: the
    requester's kernel probes the synced entry with the shared MAC as
    source, and the replies to those probes end at the peer as well."""
    tgen = _tgen()
    peer = peer_of(requester)
    target = case_reply_on_peer(tgen, MODE, requester, family)
    expect(check_zebra_host, tgen.gears[peer], 100, target, active=True)
    expect(check_host_route, tgen, peer, 100, target)
    expect(check_zebra_host, tgen.gears[requester], 100, target)
    loss_probe(tgen, ROUTED[requester], target, "mode 1 reply on peer")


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
    case_bum(_tgen(), "mode 1")


def test_es_member_down():
    "leaf1's ES member down and up again."
    case_member_down(_tgen(), MODE, leaf_pings=False)


def test_es_bond_down():
    "leaf2's ES bond down and up again."
    case_bond_down(_tgen(), MODE, leaf_pings=False)


def test_report_duplicates():
    "Turn the duplicates the pings saw into a warning."
    _tgen()
    report_dups("mode 1")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
