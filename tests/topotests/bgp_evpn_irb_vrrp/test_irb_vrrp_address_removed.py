#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What zebra has put on the devices of a redundancy-mode vrrp set goes when the
set no longer has it, on the node that serves. vrrpd on both gateways, a dual
stack set with two addresses in each family, gw1 is master.

- One address of the set removed on both gateways, the first one and the last
  one of each family: it leaves the master's device and its routes go, the
  other addresses and the election stay. Configured again it comes back.
- The kernel takes the other addresses of a subnet with the first one while
  promote_secondaries is off: zebra puts them back.
- An address that somebody puts on the device behind that is theirs.
- The set becomes an all-active one with the same addresses: zebra's go, those
  that the operator puts there behind it stay.
- The set goes: its addresses go.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from vrrp_common import (
    FAMILIES,
    FAMILY_ADDRS,
    FAMILY_DEV,
    FAMILY_MAC,
    GATEWAYS,
    GROUP_ID,
    ROOT,
    ROUTED_VNI,
    VLL,
    VMAC4_200,
    VNI,
    VPLS,
    addr,
    bd,
    check_addresses,
    check_held,
    check_master,
    check_role,
    check_routes,
    check_set_state,
    check_type2,
    check_vteps,
    device_addrs,
    edit_ok,
    edits_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    holds,
    node_dataplane,
    start,
    vip,
    vip6,
    vpls_merge,
    vrrp_set,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
SET_XPATH = VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']"

# the addresses of the set, in the order of its configuration
SET_ADDRS = {
    "ipv4": [vip(VNI), vip(VNI)[:-1] + "2"],
    "ipv6": [vip6(VNI), vip6(VNI)[:-1] + "5"],
}
LEAF = {"ipv4": "/ipv4[.='%s']", "ipv6": "/ipv6/address[.='%s']"}
FULL_LEN = {"ipv4": 32, "ipv6": 128}


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def the_set(gw):
    return vrrp_set(
        {"priority": PRIORITY[gw]},
        ipv4=SET_ADDRS["ipv4"],
        ipv6={"link-local": VLL, "address": SET_ADDRS["ipv6"]},
    )


def check_all(tgen, without=None):
    """gw1 is master with every address of the set but without, gw2 stands by
    and has none."""
    for fam in FAMILIES:
        dev = FAMILY_DEV[fam]
        for a in SET_ADDRS[fam]:
            on = a != without
            r = (
                check_addresses(tgen.gears["gw1"], fam, on, addrs=[a])
                or check_addresses(tgen.gears["gw2"], fam, False, addrs=[a])
                or check_type2(
                    tgen.gears["spine"],
                    tgen.gears["gw1"],
                    VNI,
                    **{"present" if on else "absent": [(FAMILY_MAC[fam], a)]}
                )
            )
            if r:
                return "%s %s: %s" % (dev, a, r)
    return check_role(tgen.gears["gw1"], "master") or check_role(
        tgen.gears["gw2"], "backup"
    )


def within(seconds, check, *args):
    "check(*args) is None within seconds of the clock."
    end = time.monotonic() + seconds
    while True:
        r = check(*args)
        if r is None:
            return
        assert time.monotonic() < end, "after %s s: %s" % (seconds, r)
        time.sleep(0.2)


def configure(tgen):
    for gw in GATEWAYS:
        edit_ok(tgen.gears[gw], "merge", ROOT, gateway_services(gw, sets=[the_set(gw)]))


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "gw1 is master of both families and has every address."
    tgen = _tgen()
    configure(tgen)
    expect(check_master, tgen, "gw1", count=60)
    expect(check_all, tgen)


@pytest.mark.parametrize("promote", [0, 1])
@pytest.mark.parametrize("which", ["first", "last"])
@pytest.mark.parametrize("fam", FAMILIES)
def test_address_removed(fam, which, promote):
    """An address goes on both gateways: off the master's device, the others
    stay. By hand it can be put there again. Configured, it is zebra's again."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    a = SET_ADDRS[fam][0 if which == "first" else -1]
    dev = FAMILY_DEV[fam]

    gw1.cmd_raises(
        "sysctl -w net.ipv4.conf.all.promote_secondaries=%d "
        "net.ipv4.conf.%s.promote_secondaries=%d" % (promote, dev, promote)
    )
    for gw in GATEWAYS:
        edit_ok(tgen.gears[gw], "remove", SET_XPATH + LEAF[fam] % a)
    within(10, check_all, tgen, a)

    addr(gw1, dev, "%s/%d" % (a, FULL_LEN[fam]))
    holds(check_addresses, gw1, fam, True, dev, [a], seconds=3)
    addr(gw1, dev, "%s/%d" % (a, FULL_LEN[fam]), False)

    configure(tgen)
    expect(check_all, tgen)
    expect(check_master, tgen, "gw1")


def test_set_becomes_all_active():
    """The set of the master no longer has a standby. zebra takes its addresses
    off and lets go of the devices. The addresses of such a set are the
    operator's: once they are there, the set is advertised, and they stay."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    a = {"name": "gw", "redundancy-mode": "all-active", "auto-mac-id": GROUP_ID}

    before = {fam: device_addrs(gw1, FAMILY_DEV[fam]) for fam in FAMILIES}
    edits_ok(
        gw1,
        [
            ("remove", SET_XPATH + "/vrrp", None),
            ("merge", ROOT, vpls_merge(VNI, {"irb": {"anycast": [a]}})),
        ],
    )
    for fam in FAMILIES:
        expect(check_addresses, gw1, fam, False, addrs=SET_ADDRS[fam])
    expect(check_held, gw1, down=False)
    for fam in FAMILIES:
        for a, plen in before[fam].items():
            if a in SET_ADDRS[fam] or a in FAMILY_ADDRS[fam]:
                gw1.cmd_raises(
                    "ip addr add %s/%s dev %s%s"
                    % (a, plen, FAMILY_DEV[fam], " nodad" if fam == "ipv6" else "")
                )
    expect(check_set_state, gw1, VNI, "advertised", "anycast")
    holds(
        lambda: next(
            (
                r
                for fam in FAMILIES
                for r in [check_addresses(gw1, fam, True, addrs=SET_ADDRS[fam])]
                if r
            ),
            None,
        ),
        seconds=3,
    )
    for fam in FAMILIES:
        assert device_addrs(gw1, FAMILY_DEV[fam]) == before[fam]

    edits_ok(gw1, [("remove", SET_XPATH, None)])
    edit_ok(gw1, "merge", ROOT, gateway_services("gw1", sets=[the_set("gw1")]))
    expect(check_master, tgen, "gw1", count=60)
    expect(check_all, tgen)


def test_set_removed():
    """The set goes on the master: its devices are let go without its
    addresses, and nothing is advertised of it."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    edit_ok(gw1, "remove", SET_XPATH)

    def gone():
        for fam in FAMILIES:
            r = check_addresses(
                gw1, fam, False, addrs=set(SET_ADDRS[fam]) | set(FAMILY_ADDRS[fam])
            )
            if r:
                return r
        return check_routes(tgen.gears["spine"], gw1, {ROUTED_VNI: [VMAC4_200]})

    within(10, gone)
    expect(check_held, gw1, down=False)
    expect(check_role, tgen.gears["gw2"], "master")

    configure(tgen)
    expect(check_master, tgen, "gw1", count=60)
    expect(check_all, tgen)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
