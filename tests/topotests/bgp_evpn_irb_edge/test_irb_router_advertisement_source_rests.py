#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A commit of two bridge domains, binding changes without EVPN, and a
resting interface.

Topology, fixtures and helpers: irb_router_advertisement_source_common.py.
"""

import os
import sys

import json

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAVES,
    MODULE,
    ROOT,
    config,
    edit_ok,
    keep_bgp,
    expect,
    services,
    vpls,
)
from irb_ra_common import (
    Capture,
    check_ra_oper,
    ra_sent,
    withdrawn,
)
from irb_router_advertisement_source_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    FAST,
    H1DEV,
    PREFIX200,
    _tgen,
    apply,
    irb100,
    irb200,
    nd,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


# its run-time configuration is classic BGP text
CLASSIC_BGPD = True


def test_a_commit_of_two_bridge_domains_looks_at_the_devices_once():
    """A commit that changes the router advertisements of both bridge
    domains, both sending, makes zebra walk its interfaces once for the
    router advertisements and once for the routes, not once per bridge
    domain. zebra's debug log says what started each walk: device events
    and reads in the same seconds walk too, they are not the commit's."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    log = os.path.join(leaf2.gearlogdir, "zebra.log")
    passes = ("router advertisements", "EVPN advertisement")

    def walks():
        with open(log) as f:
            return f.read().count("frr-services: device snapshot")

    def commit_walks():
        "{pass: walks a commit started}"
        with open(log) as f:
            text = f.read()
        return {
            p: text.count("frr-services: device snapshot for %s after a commit" % p)
            for p in passes
        }

    def settled():
        "The log stands still: read twice, one check apart."
        now = walks()
        last, settled.last = settled.last, now
        return None if now == last else "%d walks, was %d" % (now, last)

    # both bridge domains send, and the walks of getting there are over
    apply(leaf2, dict(FAST), dict(FAST, prefix=[{"prefix": PREFIX200}]))
    for vni in (100, 200):
        expect(check_ra_oper, leaf2, vni, "sending")
        wait_sent(leaf2, 1, vni=vni)
    settled.last = -1
    expect(settled)
    before = commit_walks()
    slower = {"max-interval": 5, "min-interval": 3}
    edit_ok(
        leaf2,
        "replace",
        ROOT,
        keep_bgp(
            leaf2,
            services(
                vpls(100, irb100("leaf2", dict(slower))),
                vpls(200, irb200(dict(slower, prefix=[{"prefix": PREFIX200}]))),
            ),
        ),
    )
    settled.last = -1
    expect(settled)
    after = commit_walks()
    assert {p: after[p] - before[p] for p in passes} == dict.fromkeys(passes, 1), (
        before,
        after,
    )


def test_a_device_change_the_binding_does_not_read_looks_at_no_device():
    """zebra binds a bridge domain's router advertisements by the links
    and addresses of its devices. A device change it learns of that
    touches neither, a netconf setting here (a speed reading is the
    other), makes it walk no interfaces."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    log = os.path.join(leaf2.gearlogdir, "zebra.log")
    knob = "net.ipv4.conf.vlan100.ignore_routes_with_linkdown"

    def walks():
        with open(log) as f:
            return f.read().count("frr-services: device snapshot")

    def settled():
        "The log stands still: read twice, one check apart."
        now = walks()
        last, settled.last = settled.last, now
        return None if now == last else "%d walks, was %d" % (now, last)

    def zebra_has(value):
        "zebra learnt the setting (a plain show, it takes no snapshot)."
        out = leaf2.vtysh_cmd("show interface vlan100 json", isjson=True)
        have = out.get("vlan100", {}).get("linkDown")
        return None if have == value else "zebra vlan100 linkDown %s" % have

    start = walks()
    apply(leaf2, dict(FAST), dict(FAST, prefix=[{"prefix": PREFIX200}]))
    for vni in (100, 200):
        expect(check_ra_oper, leaf2, vni, "sending")
        wait_sent(leaf2, 1, vni=vni)
    # the log records walks, so an unchanged count below means something
    assert walks() > start, (start, walks())
    old = leaf2.cmd_raises("sysctl -n %s" % knob).strip()
    settled.last = -1
    expect(settled)
    before = walks()
    try:
        leaf2.cmd_raises("sysctl -w %s=%d" % (knob, 1 - int(old)))
        expect(zebra_has, old == "0")
    finally:
        leaf2.cmd_raises("sysctl -w %s=%s" % (knob, old))
    expect(zebra_has, old == "1")
    settled.last = -1
    expect(settled)
    assert walks() == before, (before, walks())


def test_binding_changes_without_evpn():
    """With EVPN switched off in BGP on leaf1 the router advertisements go
    on, and they follow what binds the bridge domain to its SVI: the
    tenant's VRF, and the VLAN the bridge maps the VNI to. Nothing else
    changes meanwhile, no interface and no address."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    config(
        leaf1,
        "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
        "no advertise-all-vni\n",
    )

    def no_evpn():
        out = leaf1.vtysh_cmd("show evpn vni json", isjson=True)
        return None if not out else out

    expect(no_evpn)
    wait_sent(leaf1, 2)

    def stopped():
        expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
        sent = ra_sent(leaf1, 100)
        wait_sent(leaf2, 2)
        assert ra_sent(leaf1, 100) == sent

    def back():
        expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
        wait_sent(leaf1, 2)

    # the tenant moves to another VRF, the SVI stays where it is
    tenant = {MODULE: {"l3vpn": [{"name": "T10", "vrf": "t20"}]}}
    edit_ok(leaf1, "merge", ROOT, tenant)
    stopped()
    tenant[MODULE]["l3vpn"][0]["vrf"] = "t10"
    edit_ok(leaf1, "merge", ROOT, tenant)
    back()

    # the bridge maps the VNI to a VLAN without an SVI, and back
    leaf1.cmd_raises("bridge vlan add vid 300 dev bridge self")
    leaf1.cmd_raises("bridge vlan del vid 100 dev vxlan0")
    leaf1.cmd_raises("bridge vlan add vid 300 dev vxlan0")
    leaf1.cmd_raises("bridge vlan add vid 300 dev vxlan0 tunnel_info id 100")
    stopped()
    leaf1.cmd_raises("bridge vlan del vid 300 dev vxlan0")
    leaf1.cmd_raises("bridge vlan add vid 100 dev vxlan0")
    leaf1.cmd_raises("bridge vlan add vid 100 dev vxlan0 tunnel_info id 100")
    back()


def test_a_resting_interface_says_so_and_takes_no_withdrawal():
    """leaf1's vlan100 is the SVI of bd100, whose IRB has
    router-advertisement and sends through the macvlan on it. 'show
    interface' says that the link's advertisements are an IRB's and 'clear
    ipv6 nd prefix' is refused with that reason, whether the interface has
    'ipv6 nd' advertisements of its own or not. With them, 'show
    interface' also says that they rest, and an address that leaves the
    interface queues no withdrawal, since nothing of the interface's own
    could carry one. Without router-advertisement the same interface says
    nothing of the kind and takes the command, and what is left of that
    burst when the IRB gets its router advertisements back is dropped, not
    kept until it expires. With neither, the command says that the
    interface does not advertise."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    dev, prefix, address = "vlan100", "2001:db8:99::/64", "2001:db8:98::1/64"
    irbs, own = "advertisements of this link are an IRB's", "own settings rest"
    refused = "An IRB has the router advertisements of %s" % dev

    def shown():
        return leaf1.vtysh_cmd("show interface %s json" % dev, isjson=True)[dev]

    def text():
        return leaf1.vtysh_cmd("show interface %s" % dev)

    def rests(want):
        got = shown().get("ndRouterAdvertisementsOfIrb", False)
        return None if got == want else "ndRouterAdvertisementsOfIrb is %s" % got

    def has_address(want):
        got = address in json.dumps(shown())
        return None if got == want else "%s on %s: %s" % (address, dev, got)

    def clear():
        return leaf1.vtysh_cmd(
            "clear ipv6 nd prefix %s interface %s count 3" % (prefix, dev)
        )

    # the IRB's link, no advertisements of the interface's own
    apply(leaf1, dict(FAST))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    expect(rests, True)
    out = text()
    assert irbs in out and own not in out, out
    assert refused in clear()

    # with advertisements of its own, which rest
    nd(leaf1, dev, 77)
    expect(rests, True)
    out = text()
    assert irbs in out and own in out, out
    assert refused in clear()
    assert "ndFlush" not in shown()
    leaf1.cmd_raises("ip addr add %s dev %s nodad" % (address, dev))
    expect(has_address, True)
    leaf1.cmd_raises("ip addr del %s dev %s" % (address, dev))
    expect(has_address, False)
    assert "ndFlush" not in shown()

    # without router-advertisement the interface is its own
    apply(leaf1, None)
    expect(rests, False)
    assert irbs not in text()
    cap = Capture(h1, H1DEV)
    out = clear()
    assert "%" not in out, out
    assert [f["prefix"] for f in shown().get("ndFlush", [])] == [prefix]

    # the IRB is back before the burst's three advertisements are out
    apply(leaf1, dict(FAST))
    expect(rests, True)
    assert "ndFlush" not in shown()
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    wait_sent(leaf1, 3)
    ras, _ = cap.stop()
    drops = [
        r for r in ras if prefix in [p[0] for p in withdrawn(r).get("prefixes", [])]
    ]
    assert 1 <= len(drops) < 3, ras

    # neither: nothing on this link advertises
    nd(leaf1, dev, None)
    apply(leaf1, None)
    expect(rests, False)
    assert "Router advertisements are not enabled on %s" % dev in clear()
    apply(leaf1, dict(FAST))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
