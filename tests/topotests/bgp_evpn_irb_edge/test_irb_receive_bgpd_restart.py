# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A peer takes an immutable binding back while leaf2 has no bgpd, and a host of
leaf2 takes the address afterwards.

leaf2 is a graceful restarter: zebra keeps the peer's bindings and the routes
they came with while bgpd is away. A route that no later session of bgpd said
again binds nobody any more. It neither refuses the host nor comes back into
the kernel in its place.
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
from lib.mgmt_edit import edit_ok

from irb_edge_common import expect, holds
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    _tgen,
    check_injected,
    check_neigh,
    inject,
    reload_injector,
    stop_injector,
)
from test_irb_receive_immutable import (
    MAC1,
    MAC2,
    check_binding,
    forget,
    imm_route,
    kernel_learns,
    refusals,
)

GONE = ("10.0.200.91", "2001:db8:200::91")
KEPT = "10.0.200.92"
# what the restart left for the tests after it
SEEN = {}


def test_binding_leaves_with_its_route():
    """leaf2's bgpd is back and has said all again: zebra has the peer's
    binding of KEPT, not those of GONE."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    gr = {"mode": "restarter", "select-defer-time": 15}
    edit_ok(
        leaf2,
        "merge",
        "/frr-bgp:bgp",
        {"frr-bgp:bgp": {"all-instances": {"graceful-restart": gr}}},
    )
    bindings = [imm_route(MAC1, ip) for ip in GONE + (KEPT,)]
    inject(tgen, bindings)
    for ip in GONE + (KEPT,):
        expect(check_binding, leaf2, 200, ip, MAC1)
    # they are older than the second in which bgpd ends
    holds(check_binding, leaf2, 200, KEPT, MAC1, seconds=3)
    kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
    try:
        for ip in GONE:
            assert check_binding(leaf2, 200, ip, MAC1) is None, "not kept"
        reload_injector(tgen, bindings[-1:])
    finally:
        start_router_daemons(tgen, "leaf2", ["bgpd"])
    expect(check_injected, leaf2, 1, count=90)
    for ip in GONE:
        expect(check_neigh, leaf2, 200, ip, None, count=60)
    expect(check_binding, leaf2, 200, KEPT, MAC1)
    SEEN["restarted"] = True


def test_binding_that_is_said_again_refuses():
    "A host does not take the address of a binding bgpd said again."
    leaf2 = _tgen().gears["leaf2"]
    assert SEEN.get("restarted"), "the restart did not come to its end"
    kernel_learns(leaf2, 200, KEPT, MAC2)
    expect(check_binding, leaf2, 200, KEPT, MAC1)


def test_host_takes_the_address():
    """The kernel learns the addresses of GONE on the MAC of a host: they are
    local ones."""
    leaf2 = _tgen().gears["leaf2"]
    assert SEEN.get("restarted"), "the restart did not come to its end"
    before = refusals(leaf2, 200)
    for ip in GONE:
        kernel_learns(leaf2, 200, ip, MAC2)
    wrong = []
    for ip in GONE:
        _, got = topotest.run_and_expect(
            lambda: check_neigh(leaf2, 200, ip, "local", MAC2), None, count=15, wait=1
        )
        wrong += [got] if got else []
    refused = refusals(leaf2, 200) - before
    forget(leaf2, 200, *GONE)
    stop_injector()
    assert not wrong, "%d refused: %s" % (refused, wrong)
    assert not refused, "%d refused before they were taken" % refused


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = _tgen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
