#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A zebra restart under a standing IRB configuration. mgmtd replays the
frr-services configuration to the new zebra, which must rebuild the IRB
entries from configuration and kernel and advertise them to bgpd again,
static with sequence 0.

Standard layout of irb_edge_common.py: VNI 100 mode 2 (vlan100 unique,
macvlan gw100 anycast), VNI 200 mode 1 (anycast on vlan200).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen

from irb_edge_common import (
    LEAVES,
    ROOT,
    check_set_state,
    check_std,
    check_vteps,
    check_zebra_std,
    edit_ok,
    expect,
    std_dataplane,
    std_services,
    start,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, std_dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_baseline():
    "Both leaves take the configuration and send exactly their IRB routes."
    tgen = _tgen()
    for leaf in LEAVES:
        edit_ok(tgen.gears[leaf], "merge", ROOT, std_services(leaf))
    for leaf in LEAVES:
        expect(check_std, tgen, leaf)
        expect(check_zebra_std, tgen.gears[leaf])


def test_zebra_restart_config_replayed():
    """After leaf1's zebra restarts, mgmtd has replayed the frr-services
    configuration: every set reads advertised again."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    start_router_daemons(tgen, "leaf1", ["zebra"])
    for vni, kind in ((100, "unique"), (100, "anycast"), (200, "anycast")):
        expect(check_set_state, leaf1, vni, "advertised", kind, count=60)


def test_zebra_restart_irb_entries():
    "The new zebra has the IRB entries of every set as local entries."
    tgen = _tgen()
    expect(check_zebra_std, tgen.gears["leaf1"], count=60)


def test_zebra_restart_routes_back():
    """The new zebra advertised the IRB entries: the spine has exactly
    leaf1's IRB routes again, static with sequence 0."""
    tgen = _tgen()
    expect(check_std, tgen, "leaf1", count=60)
    expect(check_std, tgen, "leaf2")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
