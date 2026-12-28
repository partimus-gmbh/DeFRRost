#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Segment and daemon events under a mode 1 IRB with the multihomed host,
see irb_mh_common.py for the topology. Mode 1 is the layout that depends
on the EVPN-MH sync path for a host reply landing on the peer.

Whatever happens to the segment or the daemons, once things settle both
leaves send exactly their IRB routes again (static, sequence 0), zebra
holds exactly the IRB entries of mode 1, hm is advertised with the ESI,
and the single-homed hosts reach hm.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.evpn_segment import preference_ok, segment_path
from lib.mgmt_edit import edit_ok
from lib.topogen import get_topogen

from irb_mh_common import (
    ES_IF,
    HM_BOND,
    HM_IP,
    HM_IP6,
    HM_MAC,
    LEAF_MEMBER,
    LEAVES,
    MEM_IRB,
    case_config,
    case_config_loads,
    case_convergence,
    case_hm_gateway,
    case_reply_on_peer,
    diag,
    es_config,
    check_bgp_up,
    check_claimed,
    check_es,
    check_es_both,
    check_host_route,
    check_irb,
    check_learning,
    check_mem,
    check_no_peer,
    check_sets,
    check_zebra_host,
    expect,
    expect_answer,
    hm_announce,
    irb_entries,
    mobility_seq,
    mode1_dataplane,
    ping,
    report_dups,
    set_active,
    start,
    stop,
    vip,
    vip6,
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


def _settled(tgen, df_leaf="leaf1", count=60):
    """The ES, the IRB routes, the IRB entries, hm's route and the data
    plane are all back."""
    expect(check_bgp_up, tgen, count=count)
    expect(check_es_both, tgen, df_leaf, count=count)
    expect(check_irb, tgen, MODE, count=count)
    expect(check_sets, tgen, MODE)
    for leaf in LEAVES:
        expect(check_learning, tgen.gears[leaf], 2)
        expect(check_mem, tgen.gears[leaf], MEM_IRB, irb_entries(MODE))
    for leaf in LEAVES:
        set_active(tgen, leaf)
        hm_announce(tgen)
        expect(check_host_route, tgen, leaf, 100, HM_IP, count=count)
    for host in ("h1", "h2", "h3"):
        for dst in (HM_IP, HM_IP6):
            expect(ping, tgen.gears[host], dst)


def test_the_configuration_loads():
    "frr.conf of every router, the YANG section included, loaded without a refusal."
    case_config_loads(_tgen())


def test_evpn_convergence():
    "VTEPs, sessions and the ES on both leaves, leaf1 is the DF."
    case_convergence(_tgen())


def test_config():
    "Mode 1 on both leaves, hm known."
    tgen = _tgen()
    case_config(tgen, MODE, 2)
    case_hm_gateway(tgen, MODE, "leaf1")
    _settled(tgen)


def _member(tgen, leaf, up):
    tgen.gears[leaf].cmd_raises(
        "ip link set %s %s" % (LEAF_MEMBER[leaf], "up" if up else "down")
    )


def test_flap_one_member():
    "leaf1's member flaps five times in a row."
    tgen = _tgen()
    for _ in range(5):
        _member(tgen, "leaf1", False)
        _member(tgen, "leaf1", True)
    _settled(tgen)


def test_flap_both_members():
    """Both members flap, overlapping, three times: hm loses both links
    for a moment each round."""
    tgen = _tgen()
    for _ in range(3):
        _member(tgen, "leaf1", False)
        _member(tgen, "leaf2", False)
        _member(tgen, "leaf1", True)
        _member(tgen, "leaf2", True)
    _settled(tgen)


def test_df_swap():
    """leaf2 becomes the DF and back. The non-DF leaf keeps its IRB routes
    and keeps resolving hm through its peer."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    preference_ok(leaf1, ES_IF, 100)
    expect(check_es_both, tgen, "leaf2")
    expect(check_irb, tgen, MODE)
    case_reply_on_peer(tgen, MODE, "leaf1", "ipv4")
    preference_ok(leaf1, ES_IF, 50000)
    expect(check_es_both, tgen, "leaf1")
    case_reply_on_peer(tgen, MODE, "leaf2", "ipv6")
    _settled(tgen)


def test_es_removed_and_readded():
    """leaf1 loses its ES configuration while hm sends towards leaf2: leaf2
    is left alone on the ES, leaf1's hostbond1 is a plain port. The IRB
    routes of both leaves never change. With the ES configured again,
    everything is back."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    set_active(tgen, "leaf2")
    hm_announce(tgen)
    es_config(leaf1, False)
    expect(check_es, leaf2, peer=False, df=True, count=60)
    expect(check_irb, tgen, MODE)
    expect(check_mem, leaf1, MEM_IRB, irb_entries(MODE))
    expect(check_host_route, tgen, "leaf2", 100, HM_IP)
    for host in ("h1", "h3"):
        for dst in (HM_IP, HM_IP6):
            expect(ping, tgen.gears[host], dst)
    es_config(leaf1, True)
    _settled(tgen)


def test_bgpd_restart():
    "leaf2's bgpd restarts: its IRB routes and hm's route come back."
    tgen = _tgen()
    kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
    start_router_daemons(tgen, "leaf2", ["bgpd"])
    _settled(tgen, count=90)
    case_reply_on_peer(tgen, MODE, "leaf2", "ipv4")


def _hx_takes_over(tgen):
    "hm goes silent, hx on leaf2-eth3 takes over hm's MAC and addresses."
    hm, hx = tgen.gears["hm"], tgen.gears["hx"]
    hm.cmd_raises("ip link set %s down" % HM_BOND)
    hx.cmd_raises("ip addr flush dev hx-eth0")
    hx.cmd_raises("ip link set hx-eth0 down")
    hx.cmd_raises("ip link set hx-eth0 address %s" % HM_MAC)
    hx.cmd_raises("ip link set hx-eth0 up")
    hx.cmd_raises("ip addr add %s/24 dev hx-eth0" % HM_IP)
    hx.cmd_raises("ip -6 addr add %s/64 dev hx-eth0 nodad" % HM_IP6)
    hx.cmd_raises("ip route replace default via %s" % vip(100))
    hx.cmd_raises("ip -6 route replace default via %s" % vip6(100))
    hx.run("ip neigh flush all")
    expect(ping, hx, vip(100))


def _hm_comes_back(tgen):
    hm, hx = tgen.gears["hm"], tgen.gears["hx"]
    hx.cmd_raises("ip link set hx-eth0 down")
    hm.cmd_raises("ip link set %s up" % HM_BOND)
    # the bond going down took hm's default routes and IPv6 address
    hm.cmd_raises("ip addr replace %s/24 dev %s" % (HM_IP, HM_BOND))
    hm.cmd_raises("ip -6 addr replace %s/64 dev %s nodad" % (HM_IP6, HM_BOND))
    hm.cmd_raises("ip route replace default via %s" % vip(100))
    hm.cmd_raises("ip -6 route replace default via %s" % vip6(100))
    set_active(tgen, "leaf2")
    hm_announce(tgen)


def test_host_move_to_single_homed_port():
    """hm's MAC and address move from the ES to the single-homed port
    leaf2-eth3 and back. leaf2 advertises the host without the ESI and
    with a higher MAC mobility sequence. No word of leaf1 stays with the host
    at that port, so its routes go with the port. Then leaf2 advertises it
    with the ESI again, with no lower sequence. The IRB routes stay static
    all along."""
    tgen = _tgen()
    set_active(tgen, "leaf2")
    hm_announce(tgen)
    expect(check_host_route, tgen, "leaf2", 100, HM_IP)
    seq0 = mobility_seq(tgen, "leaf2", 100, HM_IP)

    _hx_takes_over(tgen)
    expect(check_host_route, tgen, "leaf2", 100, HM_IP, esi=None)

    def moved():
        s = mobility_seq(tgen, "leaf2", 100, HM_IP)
        return None if s > seq0 else "sequence %d, was %d" % (s, seq0)

    expect(moved)
    seq1 = mobility_seq(tgen, "leaf2", 100, HM_IP)
    expect(check_zebra_host, tgen.gears["leaf1"], 100, HM_IP, kind="remote")
    # what leaf1 said of the host on the ES says nothing of it at this port
    for ip in (HM_IP, HM_IP6):
        expect(check_no_peer, tgen.gears["leaf2"], 100, ip)
    expect(check_irb, tgen, MODE)
    for host in ("h1", "h3"):
        for dst in (HM_IP, HM_IP6):
            expect(ping, tgen.gears[host], dst)

    _hm_comes_back(tgen)
    expect(check_host_route, tgen, "leaf2", 100, HM_IP)

    def back():
        s = mobility_seq(tgen, "leaf2", 100, HM_IP)
        return None if s >= seq1 else "sequence %d, was %d" % (s, seq1)

    expect(back)
    expect(check_zebra_host, tgen.gears["leaf1"], 100, HM_IP)
    expect(check_irb, tgen, MODE)
    try:
        for host in ("h1", "h3"):
            for dst in (HM_IP, HM_IP6):
                expect(ping, tgen.gears[host], dst)
    except AssertionError:
        diag(tgen, "hm back on the ES")
        raise
    case_reply_on_peer(tgen, MODE, "leaf1", "ipv4")


def _mode(tgen, mode):
    entry = {"name": ES_IF, "mode": mode}
    for leaf in LEAVES:
        edit_ok(
            tgen.gears[leaf],
            "merge",
            segment_path(ES_IF),
            {"frr-services:ethernet-segment": [entry]},
        )


def test_single_active_and_back():
    """The segment becomes single-active under a host that both leaves
    advertise, leaf2 by the word of leaf1. A port that is closed shares no
    hosts, so leaf2 loses the addresses at once and not when the time for that
    word is over, which is minutes. They stay leaf1's own. Then both have them
    again."""
    tgen = _tgen()
    leaf1, leaf2 = (tgen.gears[leaf] for leaf in LEAVES)
    _settled(tgen)
    set_active(tgen, "leaf1")
    hm_announce(tgen)
    for ip in (HM_IP, HM_IP6):
        expect_answer(leaf1, 100, ip)
        for leaf in LEAVES:
            expect(check_host_route, tgen, leaf, 100, ip)
    _mode(tgen, "single-active")
    try:
        for ip in (HM_IP, HM_IP6):
            topotest.expect_within(
                functools.partial(
                    check_host_route, tgen, "leaf2", 100, ip, present=False
                ),
                None,
                15,
                "leaf2 is closed, the route of %s" % ip,
            )
        hm_announce(tgen)
        for ip in (HM_IP, HM_IP6):
            expect(ping, tgen.gears["h1"], ip)
            expect_answer(leaf1, 100, ip)
            expect(check_claimed, tgen, "leaf1", ip, True)
            expect(check_zebra_host, leaf2, 100, ip, kind="remote")
            assert (
                check_host_route(tgen, "leaf2", 100, ip, present=False) is None
            ), "leaf2 has said a host of a closed port"
    finally:
        _mode(tgen, "all-active")
    _settled(tgen)


def test_report_duplicates():
    "Turn the duplicates the pings saw into a warning."
    _tgen()
    report_dups("events")


def test_zebra_restart():
    """leaf1's zebra restarts: mgmtd replays the ES and frr-services
    configuration, and the new zebra advertises the IRB routes and hm
    again. Its ES peer is test_zebra_restart_es_peer."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    start_router_daemons(tgen, "leaf1", ["zebra"])
    expect(check_bgp_up, tgen, count=90)
    expect(check_irb, tgen, MODE, count=90)
    expect(check_sets, tgen, MODE)
    expect(check_learning, leaf1, 2)
    expect(check_mem, leaf1, MEM_IRB, irb_entries(MODE))
    set_active(tgen, "leaf1")
    hm_announce(tgen)
    expect(check_host_route, tgen, "leaf1", 100, HM_IP, count=60)
    for host in ("h1", "h2", "h3"):
        expect(ping, tgen.gears[host], HM_IP)


def test_zebra_restart_es_peer():
    """The restarted zebra knows leaf2 as ES peer again: bgpd replays its
    remote ES VTEPs. Last in the module, a failure stops the module."""
    tgen = _tgen()
    expect(check_es, tgen.gears["leaf1"], df=True, count=30)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
