#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The unique set as the source on a macvlan, a router that changes
devices while the old one is down, and IPv6 ND that rests on every
other device of the bridge domain.

Topology, fixtures and helpers: irb_router_advertisement_source_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAVES,
    add_macvlan,
    addr,
    any_mac,
    config,
    eui64_ll,
    expect,
    local_fdb,
    unique_ip6,
    unique_ll,
    unique_mac,
)
from irb_ra_common import (
    Capture,
    check_ra_oper,
    check_route,
    check_routers,
    is_final,
)
from irb_router_advertisement_source_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    FAST,
    H2DEV,
    LASTING,
    PREFIX200,
    ROUTE,
    _tgen,
    apply,
    nd,
    wait_sent,
    with_source,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_unique_source_on_a_macvlan():
    """In the default layout the unique set is a macvlan with a MAC of its
    own. With source unique each leaf sends from that macvlan, with the
    set's MAC and link-local, and with the prefix of the set's address
    although no prefix is listed. The anycast router of before, which both
    leaves sent from the SVI, runs out at h2, nobody ends it."""
    tgen = _tgen()
    h2 = tgen.gears["h2"]
    old = eui64_ll(any_mac(200))
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST), dict(FAST, prefix=[{"prefix": PREFIX200}]))
    # both leaves send it (same address and MAC, so h2 alone cannot tell)
    for name in LEAVES:
        expect(check_ra_oper, tgen.gears[name], 200, "sending", oper_device="vlan200")
        wait_sent(tgen.gears[name], 1, vni=200)
    expect(check_routers, h2, H2DEV, {old: any_mac(200)}, count=40)
    switch = Capture(h2, H2DEV)
    want = {}
    for name in LEAVES:
        leaf = tgen.gears[name]
        mac, ll = unique_mac(name, 200), unique_ll(name, 200)
        add_macvlan(leaf, "uq200", "vlan200", mac)
        addr(leaf, "uq200", ll + "/64")
        addr(leaf, "uq200", unique_ip6(name, 200) + "/64")
        local_fdb(leaf, mac, 200)
        want[ll] = mac
        apply(
            leaf,
            dict(FAST),
            with_source(FAST, "unique"),
            unique200={
                "mac": mac,
                "ipv6": {
                    "link-local": ll,
                    "address": [unique_ip6(name, 200) + "/64"],
                },
            },
        )
        expect(
            check_ra_oper,
            leaf,
            200,
            "sending",
            oper_device="uq200",
            oper_source_address=ll,
            oper_source_mac=mac,
        )
    # the anycast router runs out at h2, no goodbye ends it
    expect(check_routers, h2, H2DEV, want, count=60)
    ras, _ = switch.stop()
    # the capture saw the switch: both new routers, and no goodbye of the old
    assert set(want) <= {r["src"] for r in ras}, ras
    assert not [r for r in ras if r["src"] == old and r["lifetime"] == 0], ras
    cap = Capture(h2, H2DEV)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 2, vni=200)
    ras, _ = cap.stop()
    assert {r["src"] for r in ras} == set(want), ras
    for r in ras:
        assert r["prefixes"] == [(PREFIX200, 1, 1, 2592000, 604800)], r


def test_a_router_changes_devices_while_the_old_one_is_down():
    """leaf1's unique router of bd200 lives on a macvlan, and h2 has a
    route through it that never runs out. The macvlan goes down while the
    SVI and h2 stay up: leaf1 says goodbye for the router through the
    SVI, from the router's address, and h2 drops the router and the
    route. Then the unique set moves to another macvlan with another
    link-local: h2 gets that router and the route through it, and nothing
    more is said for the old one. When that macvlan is deleted the router
    says goodbye through the SVI again."""
    tgen = _tgen()
    h2, leaf1 = tgen.gears["h2"], tgen.gears["leaf1"]
    mac, ll = unique_mac("leaf1", 200), unique_ll("leaf1", 200)
    mac2, ll2 = "02:00:00:00:02:99", "fe80::200:99"
    address = unique_ip6("leaf1", 200) + "/64"
    other = {unique_ll("leaf2", 200): unique_mac("leaf2", 200)}
    lasting = with_source(LASTING, "unique")
    lasting["route"] = [{"prefix": ROUTE, "lifetime": "infinite"}]

    def unique200(mac, ll):
        return {"mac": mac, "ipv6": {"link-local": ll, "address": [address]}}

    apply(leaf1, dict(FAST), lasting, unique200=unique200(mac, ll))
    expect(check_routers, h2, H2DEV, dict(other, **{ll: mac}), count=40)
    expect(check_route, h2, H2DEV, ROUTE, [ll])
    expect(check_ra_oper, leaf1, 200, "sending", pending_withdrawals=0, count=40)

    cap = Capture(h2, H2DEV)
    leaf1.cmd_raises("ip link set uq200 down")
    expect(
        check_ra_oper,
        leaf1,
        200,
        "device-down",
        "uq200",
        oper_device=None,
        pending_withdrawals=0,
    )
    expect(check_routers, h2, H2DEV, other, count=10)
    expect(check_route, h2, H2DEV, ROUTE, [])

    add_macvlan(leaf1, "uq200b", "vlan200", mac2)
    addr(leaf1, "uq200b", ll2 + "/64")
    addr(leaf1, "uq200b", address)
    local_fdb(leaf1, mac2, 200)
    apply(leaf1, dict(FAST), lasting, unique200=unique200(mac2, ll2))
    expect(
        check_ra_oper,
        leaf1,
        200,
        "sending",
        oper_device="uq200b",
        oper_source_address=ll2,
        pending_withdrawals=0,
        count=60,
    )
    expect(check_routers, h2, H2DEV, dict(other, **{ll2: mac2}), count=40)
    expect(check_route, h2, H2DEV, ROUTE, [ll2])
    wait_sent(leaf1, 1, vni=200)
    ras, _ = cap.stop()
    last = [r for r in ras if r["src"] == ll and is_final(r)]
    assert last and len(last) in (1, 3), ras
    for r in last:
        assert r["routes"] == [(ROUTE, 0, 0)] and not r["prefixes"], r
        # through the SVI, the macvlan is down
        assert r["smac"] == any_mac(200), r
    first = [r for r in ras if r["src"] == ll2]
    assert first and first[0]["time"] > last[-1]["time"], ras
    assert not [r for r in ras if r["src"] == ll and r["time"] > first[0]["time"]], ras

    # the macvlan that sends is deleted: the same goodbye through the SVI
    cap = Capture(h2, H2DEV)
    leaf1.cmd_raises("ip link del uq200b")
    expect(check_ra_oper, leaf1, 200, "no-device", pending_withdrawals=0)
    expect(check_routers, h2, H2DEV, other, count=10)
    expect(check_route, h2, H2DEV, ROUTE, [])
    ras, _ = cap.stop()
    last = [r for r in ras if r["src"] == ll2 and is_final(r)]
    assert last and all(r["smac"] == any_mac(200) for r in last), ras
    assert all(r["routes"] == [(ROUTE, 0, 0)] for r in last), last

    # back to the first macvlan
    leaf1.cmd_raises("ip link set uq200 up")
    for a in (ll + "/64", address):
        leaf1.cmd_raises("ip addr replace %s dev uq200 nodad" % a)
    apply(leaf1, dict(FAST), with_source(FAST, "unique"), unique200=unique200(mac, ll))
    expect(
        check_ra_oper,
        leaf1,
        200,
        "sending",
        oper_device="uq200",
        oper_source_address=ll,
    )
    expect(check_routers, h2, H2DEV, dict(other, **{ll: mac}), count=40)


def test_ipv6_nd_rests_on_every_device_of_the_bridge_domain():
    """leaf1's unique router of bd200 sends from a macvlan. 'ipv6 nd' is
    configured on the SVI and on another macvlan of the bridge domain,
    neither of which the IRB uses. Both rest, also while the IRB's router
    is switched off: h2 hears their lifetimes only once
    router-advertisement is removed from the bridge domain."""
    tgen = _tgen()
    h2, leaf1, leaf2 = (tgen.gears[n] for n in ("h2", "leaf1", "leaf2"))
    mac, ll = unique_mac("leaf1", 200), unique_ll("leaf1", 200)
    mac2, ll2 = "02:00:00:00:02:99", "fe80::200:99"
    address = unique_ip6("leaf1", 200) + "/64"
    other = {unique_ll("leaf2", 200): unique_mac("leaf2", 200)}
    unique200 = {"mac": mac, "ipv6": {"link-local": ll, "address": [address]}}
    ra = with_source(FAST, "unique")
    nd = "no ipv6 nd suppress-ra\nipv6 nd ra-interval 3\nipv6 nd ra-lifetime %d\n"
    quiet = "ipv6 nd suppress-ra\nno ipv6 nd ra-lifetime\nno ipv6 nd ra-interval\n"
    devices = {"vlan200": 77, "uq200b": 78}

    def own_sent(dev):
        return leaf1.vtysh_cmd("show interface %s json" % dev, isjson=True)[dev].get(
            "ndRouterAdvertisementsSent", 0
        )

    def heard(leaf, count):
        "The lifetimes h2 hears while leaf sends count advertisements."
        cap = Capture(h2, H2DEV)
        wait_sent(leaf, count, vni=200)
        ras, _ = cap.stop()
        return {r["lifetime"] for r in ras}

    apply(leaf1, dict(FAST), ra, unique200=unique200)
    expect(check_ra_oper, leaf1, 200, "sending", oper_device="uq200")
    add_macvlan(leaf1, "uq200b", "vlan200", mac2)
    addr(leaf1, "uq200b", ll2 + "/64")
    local_fdb(leaf1, mac2, 200)
    for dev, lifetime in devices.items():
        config(
            leaf1, "configure terminal\ninterface %s vrf t10\n" % dev + nd % lifetime
        )
    assert not heard(leaf1, 3) & set(devices.values())
    log = leaf1.run("cat %s/zebra.log" % leaf1.gearlogdir).splitlines()
    for dev in devices:
        said = [l for l in log if "%s(t10:" % dev in l and "configuration rests" in l]
        assert said, dev

    # switched off, the bridge domain is still the IRB's
    apply(
        leaf1, dict(FAST), dict(ra, **{"admin-state": "disable"}), unique200=unique200
    )
    expect(check_ra_oper, leaf1, 200, "disabled", oper_device=None)
    assert not heard(leaf2, 3) & set(devices.values())

    # without router-advertisement both devices advertise for themselves
    base = {dev: own_sent(dev) for dev in devices}
    cap = Capture(h2, H2DEV)
    apply(leaf1, dict(FAST), None, unique200=unique200)
    for dev in devices:
        expect(
            lambda dev=dev: None if own_sent(dev) >= base[dev] + 2 else own_sent(dev),
            count=30,
        )
    ras, _ = cap.stop()
    assert set(devices.values()) <= {r["lifetime"] for r in ras}, ras

    # they say goodbye when switched off, then the IRB is back
    for dev in devices:
        config(leaf1, "configure terminal\ninterface %s vrf t10\n" % dev + quiet)
    leaf1.cmd_raises("ip link del uq200b")
    apply(leaf1, dict(FAST), ra, unique200=unique200)
    expect(check_ra_oper, leaf1, 200, "sending", oper_device="uq200")
    expect(check_routers, h2, H2DEV, dict(other, **{ll: mac}), count=40)
