#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Leaks of the IRB advertisement engine. ASAN frees the engine's entries
with their EVPN at shutdown, so a leak only shows in zebra's allocation
counters: after the frr-services configuration of a test is torn down,
currentAllocations of "EVPN IRB advertisement entry" must be back at 0,
and those of the frr-services objects back at what the node's own
configuration holds (the BGP in l3vpn default and the bridge domains of
frr.conf, without IRB), whatever happened to the devices and the
configuration before.

Standard layout of irb_edge_common.py (VNI 100 mode 2, VNI 200 mode 1).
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

from irb_edge_common import (
    MEM_IRB,
    ROOT,
    VMAC4,
    VPLS,
    add_macvlan,
    addr,
    any_mac,
    bd,
    check_mem,
    check_std,
    check_type2,
    check_vteps,
    edit_ok,
    keep_bgp,
    expect,
    mem_current,
    services,
    set_leaf,
    std_dataplane,
    std_services,
    start,
    unique_mac,
    vip,
    vni_map,
    vpls,
    zebra_mac,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

SVC_MTYPES = ("frr-services domain", "frr-services l3vpn", "frr-services vpls")
# leaf1: unique and anycast of VNI 100, anycast of VNI 200
ENTRIES = 3
# leaf1's allocations of SVC_MTYPES before any test configuration
BASELINE = {}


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


def bare(leaf):
    "The node's own frr-services configuration: frr.conf's, without IRB."
    return keep_bgp(leaf, services(vpls(100), vpls(200)))


def configure(tgen):
    leaf1 = tgen.gears["leaf1"]
    edit_ok(leaf1, "merge", ROOT, std_services("leaf1"))
    expect(check_std, tgen, "leaf1")
    expect(check_mem, leaf1, MEM_IRB, ENTRIES)


def teardown_and_check(tgen):
    """Remove the frr-services configuration of the test: no IRB route of
    leaf1 is left, zebra holds no IRB MAC, and every counter is back at its
    baseline."""
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    edit_ok(leaf1, "replace", ROOT, bare(leaf1))
    for vni in (100, 200):
        expect(check_type2, spine, leaf1, vni, (), exact=True)
    expect(check_mem, leaf1, MEM_IRB, 0)
    for mtype in SVC_MTYPES:
        expect(check_mem, leaf1, mtype, BASELINE[mtype])
    for vni, mac in (
        (100, unique_mac("leaf1", 100)),
        (100, VMAC4),
        (200, any_mac(200)),
    ):
        # a peer's route for the MAC may install once no local device has
        # it any more, only a local IRB entry would be a leak
        m = zebra_mac(leaf1, vni, mac)
        assert m is None or not m.get("irb"), "zebra still has IRB MAC %s: %s" % (
            mac,
            m,
        )


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_counter_baseline():
    """Before any configuration zebra holds no entry. leaf2 keeps a
    standing configuration as remote VTEP with IRB routes."""
    tgen = _tgen()
    expect(check_mem, tgen.gears["leaf1"], MEM_IRB, 0)
    for mtype in SVC_MTYPES:
        BASELINE[mtype] = mem_current(tgen.gears["leaf1"], mtype)
    edit_ok(tgen.gears["leaf2"], "merge", ROOT, std_services("leaf2"))
    expect(check_std, tgen, "leaf2")


def test_plain_teardown():
    "Configure, advertise, tear down: back to 0."
    tgen = _tgen()
    configure(tgen)
    teardown_and_check(tgen)


def test_cycles():
    "Five configure and teardown cycles in a row end at 0."
    tgen = _tgen()
    for _ in range(5):
        configure(tgen)
        edit_ok(
            tgen.gears["leaf1"],
            "replace",
            ROOT,
            bare(tgen.gears["leaf1"]),
        )
    teardown_and_check(tgen)


def test_teardown_after_routes_mac_and_mac_ip_disable():
    """MAC-only entries and a disabled bridge domain at teardown time
    release everything too."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    configure(tgen)
    set_leaf(leaf1, 100, "irb/unique/advertise/routes", "mac")
    set_leaf(leaf1, 200, "irb/anycast[name=gw]/advertise/routes", "mac")
    # the addresses of the two MAC-only sets are still held, not exported
    expect(check_mem, leaf1, MEM_IRB, ENTRIES + 2)
    set_leaf(leaf1, 100, "domain[name=dc]/evpn/mac-ip/advertise", "disable")
    expect(check_type2, tgen.gears["spine"], leaf1, 100, (), exact=True)
    teardown_and_check(tgen)


def test_teardown_with_devices_down():
    """Teardown while the SVI and the VXLAN device are down, devices
    coming back afterwards: nothing is re-created from stale state."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    configure(tgen)
    leaf1.cmd_raises("ip link set vlan100 down")
    leaf1.cmd_raises("ip link set vxlan0 down")
    edit_ok(leaf1, "replace", ROOT, bare(leaf1))
    leaf1.cmd_raises("ip link set vxlan0 up")
    leaf1.cmd_raises("ip link set vlan100 up")
    expect(check_vteps, tgen, count=60)
    teardown_and_check(tgen)


def test_teardown_after_device_delete():
    """The gateway macvlan deleted under the configuration, then teardown:
    back to 0. The macvlan is restored for later."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    configure(tgen)
    leaf1.cmd_raises("ip link del gw100")
    expect(check_mem, leaf1, MEM_IRB, ENTRIES - 1)
    teardown_and_check(tgen)
    add_macvlan(leaf1, "gw100", "vlan100", VMAC4)
    addr(leaf1, "gw100", vip(100) + "/32")


def test_vpls_delete_keeps_others():
    """Deleting one bridge domain releases exactly its entries, the
    other's stay."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    configure(tgen)
    edit_ok(leaf1, "remove", VPLS.format(bd(100)))
    expect(check_mem, leaf1, MEM_IRB, 1)
    expect(check_std, tgen, "leaf1", (200,))
    teardown_and_check(tgen)


def test_vni_unmap_releases():
    """Losing VNI 100 on vxlan0 (VNI 200 stays) frees the entries of its
    EVPN, mapping it again re-creates them, and teardown ends at 0."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    configure(tgen)
    vni_map(leaf1, 100, add=False)
    expect(check_mem, leaf1, MEM_IRB, 1)
    vni_map(leaf1, 100)
    expect(check_mem, leaf1, MEM_IRB, ENTRIES, count=60)
    expect(check_std, tgen, "leaf1", count=60)
    teardown_and_check(tgen)


def test_leaf2_untouched():
    "leaf2's standing configuration was never disturbed."
    tgen = _tgen()
    expect(check_std, tgen, "leaf2")
    expect(check_mem, tgen.gears["leaf2"], MEM_IRB, ENTRIES)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
