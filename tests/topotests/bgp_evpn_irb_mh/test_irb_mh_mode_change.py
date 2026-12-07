#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
IRB mode changes on the fly with the multihomed host present, see
irb_mh_common.py for the topology and the modes.

Both leaves start in mode 1 and go to mode 2 and back, then to mode 4 and
back, each step one "edit replace" of the whole frr-services tree
followed by the kernel re-layout an operator would do. After every step
the spine holds exactly the IRB routes of the new mode (nothing left of
the old one), zebra holds exactly the IRB entries of the new mode
(memory counter "EVPN IRB advertisement entry"), hm is advertised with
the ESI again and is reachable. Turning learning off while the anycast
set is on the SVI is refused.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_ok
from lib.topogen import get_topogen

from irb_mh_common import (
    HM_IP,
    HM_IP6,
    LEAVES,
    MEM_IRB,
    ROOT,
    ROUTED,
    VNIS,
    VPLS,
    bd,
    case_config,
    case_config_loads,
    case_convergence,
    case_hm_gateway,
    case_reply_on_peer,
    check_es_both,
    check_host_route,
    check_irb,
    check_learning,
    check_mem,
    check_sets,
    check_type2,
    edit_refused,
    edit_ok,
    expect,
    hm_announce,
    irb_entries,
    irb_macs,
    mode1_dataplane,
    mode1_to_mode2_kernel,
    mode2_to_mode1_kernel,
    mode4_unique_kernel,
    mode_services,
    ping,
    report_dups,
    set_active,
    start,
    stop,
    vpls_merge,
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


def _switch(tgen, mode, kernel):
    """Replace the frr-services tree of both leaves with mode, then run
    kernel(leaf, vni) on every VNI of both leaves."""
    for leaf in LEAVES:
        edit_ok(tgen.gears[leaf], "replace", ROOT, mode_services(mode, leaf))
    for leaf in LEAVES:
        for vni in VNIS:
            if kernel:
                kernel(tgen.gears[leaf], vni)


def _settled(tgen, mode, learning):
    """Everything of mode is in place and nothing of the others: exact IRB
    routes, set states, the learning knobs, the entry counters. hm is
    advertised with the ESI again and reachable from both routed hosts,
    and a resolution through the peer works."""
    expect(check_irb, tgen, mode, count=60)
    expect(check_sets, tgen, mode)
    for leaf in LEAVES:
        expect(check_learning, tgen.gears[leaf], learning)
        expect(check_mem, tgen.gears[leaf], MEM_IRB, irb_entries(mode))
    expect(check_es_both, tgen)
    # the gateway MACs changed: the hosts learn them again, as after a
    # gratuitous ARP of the new gateway
    for host in ("h1", "h2", "h3"):
        tgen.gears[host].run("ip neigh flush all")
    set_active(tgen, "leaf2")
    hm_announce(tgen)
    expect(check_host_route, tgen, "leaf2", 100, HM_IP)
    for host in ROUTED.values():
        for dst in (HM_IP, HM_IP6):
            expect(ping, tgen.gears[host], dst)
    for leaf in LEAVES:
        case_reply_on_peer(tgen, mode, leaf, "ipv4")


def test_the_configuration_loads():
    "frr.conf of every router, the YANG section included, loaded without a refusal."
    case_config_loads(_tgen())


def test_evpn_convergence():
    "VTEPs, sessions and the ES on both leaves, leaf1 is the DF."
    case_convergence(_tgen())


def test_mode1():
    "Start in mode 1 with hm resolved through the peer."
    tgen = _tgen()
    case_config(tgen, 1, 2)
    case_hm_gateway(tgen, 1, "leaf1")
    _settled(tgen, 1, 2)


def _refused(tgen, op, xpath, data, message):
    """A commit mgmtd must refuse with message, leaving the running and
    the candidate configuration and the routes as they are
    (edit_refused())."""
    edit_refused(
        tgen.gears["leaf1"],
        op,
        xpath,
        data,
        message,
        ROOT,
        unchanged=lambda: expect(check_irb, tgen, 1),
    )


def test_refuse_learning_off_in_mode1():
    """Mode 1 needs unsolicited-neighbor-learning enable: disabling it or
    removing it is refused."""
    tgen = _tgen()
    msg = "'unsolicited-neighbor-learning enable'"
    off = vpls_merge(100, {"irb": {"unsolicited-neighbor-learning": "disable"}})
    _refused(tgen, "merge", ROOT, off, msg)
    _refused(
        tgen,
        "remove",
        VPLS.format(bd(100)) + "/irb/unsolicited-neighbor-learning",
        None,
        msg,
    )
    expect(check_learning, tgen.gears["leaf1"], 2)


def test_mode1_to_mode2():
    "Mode 1 to mode 2: the shared SVI MAC goes, unique and macvlans come."
    tgen = _tgen()
    _switch(tgen, 2, mode1_to_mode2_kernel)
    _settled(tgen, 2, 0)


def test_mode2_to_mode1():
    "And back to mode 1."
    tgen = _tgen()
    _switch(tgen, 1, mode2_to_mode1_kernel)
    _settled(tgen, 1, 2)


def test_mode1_to_mode4():
    """Mode 1 to mode 4: the unique set comes on a macvlan, the anycast set
    stays on the SVI and its routes never go away."""
    tgen = _tgen()
    spine = tgen.gears["spine"]
    for leaf in LEAVES:
        for vni in VNIS:
            mode4_unique_kernel(tgen.gears[leaf], vni)
    _switch(tgen, 4, None)
    _settled(tgen, 4, 2)


def test_mode4_to_mode1():
    "And back to mode 1, the unique routes are withdrawn."
    tgen = _tgen()
    _switch(tgen, 1, None)
    for leaf in LEAVES:
        for vni in VNIS:
            tgen.gears[leaf].cmd_raises("ip link del u%d" % vni)
    _settled(tgen, 1, 2)


def test_teardown():
    """Removing the IRB of every bridge domain withdraws every IRB route and
    frees every entry, the learned host stays advertised. Reconfiguring
    mode 1 brings everything back. The bridge domains stay: with a model
    bgpd they are what puts the VNIs in EVPN, so removing the whole
    frr-services tree would withdraw the host too."""
    tgen = _tgen()
    for leaf in LEAVES:
        edits_ok(
            tgen.gears[leaf],
            [("remove", VPLS.format(bd(vni)) + "/irb", None) for vni in VNIS],
        )
    for leaf in LEAVES:
        for vni in VNIS:
            expect(
                check_type2,
                tgen.gears["spine"],
                tgen.gears[leaf],
                vni,
                (),
                exact=True,
                only_macs=irb_macs(leaf, vni),
            )
        expect(check_mem, tgen.gears[leaf], MEM_IRB, 0)
    hm_announce(tgen)
    expect(check_host_route, tgen, "leaf2", 100, HM_IP)
    case_config(tgen, 1, 2)
    _settled(tgen, 1, 2)


def test_report_duplicates():
    "Turn the duplicates the pings saw into a warning."
    _tgen()
    report_dups("mode change")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
