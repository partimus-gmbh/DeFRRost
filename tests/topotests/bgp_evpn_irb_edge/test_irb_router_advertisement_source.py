#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The source of an IRB's router advertisements, and when the router leaves.

VNI 100 as in test_irb_router_advertisement.py: vlan100 with the leaf's
unique MAC and addresses (its link-local is the kernel's, from the MAC),
anycast set gw on the macvlans gw100 and gw100v6 (fe80::1). gw100b
(00:00:5e:00:02:02, fe80::2) is there for a second anycast set. h1 is
behind leaf1.

VNI 200 has the default layout: the anycast set is on the SVI vlan200 with
a shared MAC, and its link-local is the one the kernel derives from that
MAC, the same on both leaves. h2 is behind leaf2.

- source unique: every node is a router of its own. A node that stops, by
  configuration or with zebra, says so, and hosts drop it at once.
- source anycast: the set named, of several. With redundancy-mode
  external-vrrp only the node that has the addresses sends.
- link-local auto: the device's own link-local is the source.
- The unique set as the source when it lives on a macvlan.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import start_router_daemons
from lib.topogen import get_topogen

from irb_edge_common import (
    config,
    HOSTS,
    LEAVES,
    MODULE,
    ROOT,
    VLL,
    VMAC6,
    add_macvlan,
    add_svi,
    addr,
    any_mac,
    base_dataplane,
    check_vteps,
    edit_ok,
    edit_refused,
    eui64_ll,
    expect,
    host_mac,
    host_ports,
    local_fdb,
    mode2_devices,
    services,
    start,
    unique_ip,
    unique_ip6,
    unique_ll,
    unique_mac,
    vip,
    vip6,
    vpls,
    zebra_mac,
    zebra_neigh,
)
from irb_ra_common import (
    Capture,
    check_ra_oper,
    check_default_routes,
    check_onlink,
    check_no_repeats,
    check_paced,
    check_ra_sent,
    check_ra_sent_to_all,
    check_route,
    check_routers,
    check_slaac,
    content,
    default_routers,
    is_final,
    withdrawn,
    ra_oper,
    ra_sent,
    ra_sent_to_all,
    solicit,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

H1DEV = "h1-eth0"
H2DEV = "h2-eth0"
FAST = {"max-interval": 4, "min-interval": 3}
# a router hosts keep for 2.5 hours unless it tells them to drop it
LASTING = {"max-interval": 4, "min-interval": 3, "router-lifetime": 9000}
# the same with a preference and a route through it that never runs out
ROUTE = "2001:db8:f00::/48"
ROUTE2 = "2001:db8:f01::/48"
UNIQUE = dict(
    LASTING,
    **{
        "source": {"unique": [None]},
        "router-preference": "high",
        "route": [{"prefix": ROUTE, "lifetime": "infinite"}],
    }
)
VMAC6B = "00:00:5e:00:02:02"
VLLB = "fe80::2"
PREFIX100 = "2001:db8:100::/64"
PREFIX200 = "2001:db8:200::/64"


def kernel_ll(leaf):
    "The link-local the kernel gave vlan100 on a leaf, from its unique MAC."
    return eui64_ll(unique_mac(leaf, 100))


def svi200(leaf, kernel_link_local=True):
    """vlan200 with the shared MAC and the anycast addresses. Its
    link-local is the kernel's, or the same address added by hand: once
    the leaves see each other the kernel's duplicate address detection
    would find the other leaf's."""
    svi = add_svi(leaf, 200, any_mac(200), addrgen=kernel_link_local)
    if not kernel_link_local:
        addr(leaf, svi, eui64_ll(any_mac(200)) + "/64")
    addr(leaf, svi, vip(200) + "/24")
    addr(leaf, svi, vip6(200) + "/64")
    local_fdb(leaf, any_mac(200), 200)


def gw100v6(leaf):
    add_macvlan(leaf, "gw100v6", "vlan100", VMAC6)
    addr(leaf, "gw100v6", VLL + "/64")
    addr(leaf, "gw100v6", vip6(100) + "/128")


def dataplane(leaf):
    base_dataplane(leaf)
    mode2_devices(leaf, 100)
    addr(leaf, "vlan100", unique_ip6(leaf.name, 100) + "/64")
    gw100v6(leaf)
    add_macvlan(leaf, "gw100b", "vlan100", VMAC6B)
    addr(leaf, "gw100b", VLLB + "/64")
    local_fdb(leaf, VMAC6, 100)
    local_fdb(leaf, VMAC6B, 100)
    svi200(leaf)
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")
    host_ports(leaf)


def irb100(leaf, ra, second_set=False, external=False, unique_link_local=None, ll=VLL):
    "ll: the link-local of anycast set gw, None for auto."
    gw = {"name": "gw", "ipv4": [vip(100)], "ipv6": {"address": [vip6(100)]}}
    if ll:
        gw["ipv6"]["link-local"] = ll
    if external:
        gw["redundancy-mode"] = "external-vrrp"
    node = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "advertise-router-flag": "enable",
        "unique": {
            "ipv4": {"address": [unique_ip(leaf, 100) + "/24"]},
            "ipv6": {"address": [unique_ip6(leaf, 100) + "/64"]},
        },
        "anycast": [gw],
    }
    if unique_link_local:
        node["unique"]["ipv6"]["link-local"] = unique_link_local
    if second_set:
        node["anycast"].append(
            {"name": "gw2", "mac": VMAC6B, "ipv6": {"link-local": VLLB}}
        )
    if ra is not None:
        node["router-advertisement"] = ra
    return node


def irb200(ra, unique=None):
    node = {
        "unsolicited-neighbor-learning": "enable",
        "advertise-router-flag": "enable",
        "anycast": [
            {
                "name": "gw",
                "mac": any_mac(200),
                "ipv4": [vip(200)],
                "ipv6": {"address": [vip6(200)]},
            }
        ],
    }
    if unique:
        node["unique"] = unique
    if ra is not None:
        node["router-advertisement"] = ra
    return node


def with_source(ra, source):
    "ra with its source: 'unique' or the name of an anycast set."
    ra = dict(ra)
    ra["source"] = {"unique": [None]} if source == "unique" else {"anycast": source}
    return ra


def apply(leaf, ra100, ra200=None, unique200=None, **kwargs):
    "The whole configuration of a leaf in one commit."
    edit_ok(
        leaf,
        "replace",
        ROOT,
        services(
            vpls(100, irb100(leaf.name, ra100, **kwargs)),
            vpls(200, irb200(ra200, unique200)),
        ),
    )


def wait_sent(leaf, more, vni=100):
    expect(check_ra_sent, leaf, vni, ra_sent(leaf, vni) + more, count=60)


def wait_sent_to_all(leaf, more, vni=100):
    "Wait until the leaf sent more further advertisements to all nodes."
    expect(check_ra_sent_to_all, leaf, vni, ra_sent_to_all(leaf, vni) + more, count=60)


def svi_back(leaf):
    "leaf's vlan100 is up again, with its unique address."
    leaf.cmd_raises("ip link set vlan100 up")
    leaf.cmd_raises(
        "ip addr replace %s/64 dev vlan100 nodad" % unique_ip6(leaf.name, 100)
    )


def stop_zebra(leaf):
    "Stop zebra the orderly way (SIGTERM) and wait until it is gone."
    pid = leaf.cmd_raises("cat /var/run/frr/zebra.pid").strip()
    leaf.cmd_raises("kill -TERM %s" % pid)

    def gone():
        return None if leaf.run("kill -0 %s 2>&1" % pid).strip() else "zebra still runs"

    expect(gone, count=60)


def ping6(host, target):
    out = host.run("ping -6 -c 1 -W 1 %s" % target)
    return None if " 0% packet loss" in out else out


def routers(*leaves):
    "The unique routers of leaves as h1 knows them: link-local to MAC."
    return {kernel_ll(n): unique_mac(n, 100) for n in leaves}


def onlink(prefix):
    "A prefix of the list that is on-link only, for ever."
    return {"prefix": prefix, "autonomous": "disable", "valid-lifetime": "infinite"}


def names(ras, *prefixes):
    "The advertisements that name one of the prefixes, in whatever way."
    return [
        r for r in ras if [x for x in r["prefixes"] + r["routes"] if x[0] in prefixes]
    ]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane)
    for host, dev in (("h1", H1DEV), ("h2", H2DEV)):
        for knob in ("accept_ra=2", "autoconf=1", "accept_ra_rt_info_max_plen=64"):
            tgen.gears[host].cmd_raises("sysctl -w net.ipv6.conf.%s.%s" % (dev, knob))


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


def test_unique_source_one_router_per_node():
    """With source unique each leaf sends from vlan100, its unique MAC and
    the link-local the kernel gave the SVI. h1 has two default routers and
    the advertised route through each."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    for name in LEAVES:
        apply(tgen.gears[name], dict(UNIQUE))
    for name in LEAVES:
        expect(
            check_ra_oper,
            tgen.gears[name],
            100,
            "sending",
            oper_device="vlan100",
            oper_source_address=kernel_ll(name),
            oper_source_mac=unique_mac(name, 100),
        )
    expect(check_routers, h1, H1DEV, routers(*LEAVES), count=40)
    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))


def test_unique_router_says_when_it_stops():
    """leaf1 stops being a router by admin-state disable, by the removal
    of the configuration, by zebra stopping and by 'shutdown' on its
    interface. Each time it sends a final advertisement from its
    link-local, with router lifetime 0, medium preference, its route at
    lifetime 0 and nothing else. h1 drops that router and the route
    through it at once, although both were good for hours or for ever,
    and keeps leaf2's and the on-link prefix."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    on = dict(UNIQUE)
    off = dict(on, **{"admin-state": "disable"})

    def stops(how):
        expect(check_routers, h1, H1DEV, routers(*LEAVES), count=40)
        expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))
        cap = Capture(h1, H1DEV)
        how()
        expect(check_routers, h1, H1DEV, routers("leaf2"), count=10)
        expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"), count=10)
        ras, _ = cap.stop()
        final = [r for r in ras if r["lifetime"] == 0]
        assert final, ras
        for r in final:
            assert (r["src"], r["smac"]) == (
                kernel_ll("leaf1"),
                unique_mac("leaf1", 100),
            ), r
            # RFC 4191: no preference with lifetime 0
            assert r["prf"] == 0, r
            assert r["routes"] == [(ROUTE, 0, 0)], r
            # nothing else: the prefix belongs to the link, leaf2 still routes it
            assert is_final(r) and not r["prefixes"] and r["mtu"] is None, r
            assert (r["hop"], r["reachable"], r["retrans"]) == (0, 0, 0), r
        expect(check_onlink, h1, H1DEV, PREFIX100)
        # leaf2 goes on, h1 keeps it
        wait_sent(leaf2, 2)
        expect(check_routers, h1, H1DEV, routers("leaf2"))

    stops(lambda: apply(leaf1, off))
    expect(check_ra_oper, leaf1, 100, "disabled", oper_device=None)
    apply(leaf1, on)

    stops(lambda: apply(leaf1, None))
    assert ra_oper(leaf1, 100) == {}
    apply(leaf1, on)

    stops(lambda: stop_zebra(leaf1))
    start_router_daemons(tgen, "leaf1", ["zebra"])
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    expect(check_vteps, tgen, count=60)

    # 'shutdown' on the interface: zebra takes the link down itself and the
    # router says goodbye before it does
    own = "configure terminal\ninterface vlan100 vrf t10\n"
    stops(lambda: config(leaf1, own + "shutdown\n"))
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    config(leaf1, own + "no shutdown\n")
    # the kernel dropped the global address with the link
    leaf1.cmd_raises(
        "ip addr replace %s/64 dev vlan100 nodad" % unique_ip6("leaf1", 100)
    )
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    expect(check_vteps, tgen, count=60)
    expect(check_routers, h1, H1DEV, routers(*LEAVES), count=40)


def test_unique_router_leaves_with_its_address():
    """leaf2's link-local is taken off vlan100: the router at that address
    is gone, leaf2 tells the hosts from the address it no longer has, and
    reads no-source-address. With the address back it sends again."""
    tgen = _tgen()
    h1, leaf2 = tgen.gears["h1"], tgen.gears["leaf2"]
    ll = kernel_ll("leaf2")
    expect(check_routers, h1, H1DEV, routers(*LEAVES), count=40)

    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))

    sent = ra_sent(leaf2, 100)
    cap = Capture(h1, H1DEV)
    addr(leaf2, "vlan100", ll + "/64", add=False)
    expect(check_routers, h1, H1DEV, routers("leaf1"), count=10)
    # the route through the departed address goes with it
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf1"), count=10)
    expect(
        check_ra_oper,
        leaf2,
        100,
        "no-source-address",
        "vlan100 has no link-local",
        oper_device=None,
    )
    ras, _ = cap.stop()
    final = [r for r in ras if r["lifetime"] == 0]
    assert len(final) == 3 and all(r["src"] == ll for r in final), ras
    assert all(r["routes"] == [(ROUTE, 0, 0)] for r in final), final
    # the IRB counts them like every other advertisement it sent
    assert ra_sent(leaf2, 100) - sent >= len([r for r in ras if r["src"] == ll])

    addr(leaf2, "vlan100", ll + "/64")
    expect(check_ra_oper, leaf2, 100, "sending", oper_source_address=ll)
    expect(check_routers, h1, H1DEV, routers(*LEAVES), count=40)
    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))


def test_unique_router_and_what_a_commit_changes():
    """A commit takes leaf1's route out: h1 drops the route through leaf1
    and keeps leaf1 as a router. Another commit gives leaf1 another source
    address and another route, and takes out an on-link prefix and a DNS
    server, all at once. The router at the old address leaves: its final
    advertisement ends the route h1 has through it and withdraws the
    prefix and the server the commit took out, and names nothing of what
    the new router has. With that nothing is owed any more: the new router
    withdraws nothing. h1 has the new route through the new address only,
    no on-link route for the prefix that went and still one for the
    prefix that stays."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    # an address above the kernel's, so that link-local auto stays with that
    old, new = kernel_ll("leaf1"), "fe80::f00:0:0:11"
    both = routers(*LEAVES)

    no_route = dict(UNIQUE)
    del no_route["route"]
    apply(leaf1, no_route)
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"), count=10)
    expect(check_routers, h1, H1DEV, both)

    # leaf1 alone advertises two more prefixes and two DNS servers
    stays, goes = "2001:db8:77::/64", "2001:db8:78::/64"
    rich = dict(UNIQUE)
    rich["prefix"] = [onlink(stays), onlink(goes)]
    rich["dns"] = {"server": ["2001:db8::53", "2001:db8::54"]}
    apply(leaf1, rich)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_onlink, h1, H1DEV, stays)
    expect(check_onlink, h1, H1DEV, goes)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    addr(leaf1, "vlan100", new + "/64")
    moved = dict(rich)
    moved["route"] = [{"prefix": ROUTE2, "lifetime": "infinite"}]
    moved["prefix"] = [onlink(stays)]
    moved["dns"] = {"server": ["2001:db8::53"]}
    cap = Capture(h1, H1DEV)
    apply(leaf1, moved, unique_link_local=new)
    expect(check_ra_oper, leaf1, 100, "sending", oper_source_address=new)
    want = {new: unique_mac("leaf1", 100)}
    want.update(routers("leaf2"))
    expect(check_routers, h1, H1DEV, want, count=10)
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"), count=10)
    expect(check_route, h1, H1DEV, ROUTE2, [new])
    expect(check_onlink, h1, H1DEV, goes, present=False)
    expect(check_onlink, h1, H1DEV, stays)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    wait_sent(leaf1, 1)
    ras, _ = cap.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None

    # the one final advertisement of the router at the old address
    last = [r for r in ras if r["src"] == old and r["lifetime"] == 0]
    assert len(last) == 1 and is_final(last[0]), last
    assert last[0]["routes"] == [(ROUTE, 0, 0)], last
    assert last[0]["prefixes"] == [(goes, 1, 0, 0, 0)], last
    assert last[0]["rdnss"] == [(0, "2001:db8::54")], last
    # the router at the new address has nothing left to withdraw
    mine = [r for r in ras if r["src"] == new]
    assert len(mine) >= 2 and not [r for r in mine if withdrawn(r)], mine
    assert not names(mine, ROUTE, goes), mine
    for r in mine:
        assert (stays, 1, 0, 0xFFFFFFFF, 604800) in r["prefixes"], r
        assert r["routes"] == [(ROUTE2, 0, 0xFFFFFFFF)], r
        assert (12, "2001:db8::53") in r["rdnss"], r
    # from the final one on no advertisement names the prefix that went as valid
    later = [r for r in ras if r["time"] >= last[0]["time"]]
    assert not [r for r in later for p in r["prefixes"] if p[0] == goes and p[3]], later

    # and back the same way
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_source_address=old)
    addr(leaf1, "vlan100", new + "/64", add=False)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_route, h1, H1DEV, ROUTE2, [])
    expect(check_onlink, h1, H1DEV, stays, present=False)


def test_what_commits_take_out_while_the_device_is_down():
    """leaf1's SVI is down when commits take its route out, so leaf1
    cannot tell h1, which keeps the route: it is valid for ever. What
    leaf1 owes h1 is what it sent, whatever the commits in between: one
    that changes something else before the route goes, or the route put
    back and taken out again. When the SVI is back leaf1 withdraws the
    route with its first three advertisements. A route that is in the
    configuration again by then is not withdrawn."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    with_route = dict(UNIQUE)
    no_route = dict(UNIQUE)
    del no_route["route"]

    def outage(*commits, owed):
        """The SVI is down while the commits are made, then back. Returns
        leaf1's advertisements h1 hears from then on."""
        expect(check_route, h1, H1DEV, ROUTE, both)
        expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
        leaf1.cmd_raises("ip link set vlan100 down")
        expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
        for ra in commits:
            apply(leaf1, ra)
        expect(
            check_ra_oper,
            leaf1,
            100,
            "not-bound",
            oper_device=None,
            pending_withdrawals=owed,
        )
        # h1 heard nothing of it
        assert check_route(h1, H1DEV, ROUTE, both) is None
        assert check_default_routes(h1, H1DEV, both) is None

        cap = Capture(h1, H1DEV)
        leaf1.cmd_raises("ip link set vlan100 up")
        leaf1.cmd_raises(
            "ip addr replace %s/64 dev vlan100 nodad" % unique_ip6("leaf1", 100)
        )
        expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
        expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
        wait_sent(leaf1, 2)
        ras, _ = cap.stop()
        assert check_paced(ras) is None and check_no_repeats(ras) is None
        expect(check_routers, h1, H1DEV, both, count=40)
        expect(check_vteps, tgen, count=60)
        return [r for r in ras if r["src"] == mine]

    # a commit that changes something else, then one that takes the route out
    other = {"current-hop-limit": 32}
    ras = outage(dict(with_route, **other), dict(no_route, **other), owed=1)
    assert [withdrawn(r) for r in ras[:3]] == [{"routes": [ROUTE]}] * 3, ras
    assert len(ras) > 3 and not [r for r in ras[3:] if withdrawn(r)], ras
    assert all(r["hop"] == 32 for r in ras), ras
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"))
    apply(leaf1, with_route)

    # out, back in and out again
    ras = outage(no_route, with_route, no_route, owed=1)
    assert [withdrawn(r) for r in ras[:3]] == [{"routes": [ROUTE]}] * 3, ras
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"))
    apply(leaf1, with_route)

    # out and back in: nothing is owed, nothing is withdrawn
    ras = outage(no_route, with_route, owed=0)
    assert ras and not [r for r in ras if withdrawn(r)], ras
    assert all(r["routes"] == [(ROUTE, 0, 0xFFFFFFFF)] for r in ras), ras
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_a_router_that_stops_names_nothing_new():
    """One commit moves the tenant to another VRF and replaces leaf1's
    on-link prefix and its route. The SVI stays in its VRF, so leaf1's
    router stops. Its final advertisement ends the route h1 has through
    it and withdraws the prefix h1 has, and names neither the new prefix
    nor the new route: h1 never has those. With that leaf1 owes nothing.
    With the tenant back in its VRF it advertises the new ones and
    withdraws nothing."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    old_prefix, new_prefix = "2001:db8:a100::/64", "2001:db8:a200::/64"
    old = dict(UNIQUE, prefix=[onlink(old_prefix)])
    new = dict(UNIQUE, prefix=[onlink(new_prefix)])
    new["route"] = [{"prefix": ROUTE2, "lifetime": "infinite"}]

    def tenant(ra, vrf):
        cfg = services(
            vpls(100, irb100("leaf1", ra)),
            vpls(200, irb200(None)),
        )
        cfg[MODULE]["l3vpn"][0]["vrf"] = vrf
        edit_ok(leaf1, "replace", ROOT, cfg)

    tenant(old, "t10")
    expect(check_onlink, h1, H1DEV, old_prefix)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    cap = Capture(h1, H1DEV)
    tenant(new, "t20")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    expect(check_routers, h1, H1DEV, routers("leaf2"), count=10)
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"))
    expect(check_onlink, h1, H1DEV, old_prefix, present=False)
    ras, _ = cap.stop()
    last = [r for r in ras if r["src"] == mine and r["lifetime"] == 0]
    assert len(last) == 1 and is_final(last[0]), ras
    assert last[0]["routes"] == [(ROUTE, 0, 0)], last
    assert last[0]["prefixes"] == [(old_prefix, 1, 0, 0, 0)], last
    assert not names(ras, new_prefix, ROUTE2), ras
    assert check_onlink(h1, H1DEV, new_prefix, present=False) is None
    assert check_route(h1, H1DEV, ROUTE2, []) is None
    # the default route, the route and the prefix ended
    expect(check_ra_oper, leaf1, 100, "not-bound", pending_withdrawals=0)

    cap = Capture(h1, H1DEV)
    tenant(new, "t10")
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE2, [mine])
    expect(check_onlink, h1, H1DEV, new_prefix)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    wait_sent(leaf1, 1)
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == mine]
    assert len(ras) >= 2 and not [r for r in ras if withdrawn(r)], ras
    assert not names(ras, ROUTE, old_prefix), ras

    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_route, h1, H1DEV, ROUTE2, [])
    expect(check_onlink, h1, H1DEV, new_prefix, present=False)


def test_a_router_that_moves_to_another_bridge_domain():
    """One commit on leaf1 swaps the VNIs of the two bridge domains and
    replaces bd100's on-link prefix and its route: the router of bd100
    moves from vlan100, where h1 is, to vlan200, where h2 is, and both
    SVIs stay up. On the old link the final advertisement ends the route
    and withdraws the old prefix, and h1 never hears of the new prefix or
    the new route. On the new link h2 gets the new router, prefix and
    route, and never hears of the old ones, also not that they ended. The
    way back does the same in the other direction."""
    tgen = _tgen()
    h1, h2, leaf1 = (tgen.gears[n] for n in ("h1", "h2", "leaf1"))
    here, there = kernel_ll("leaf1"), eui64_ll(any_mac(200))
    both = routers(*LEAVES)
    old_prefix, new_prefix = "2001:db8:a100::/64", "2001:db8:a200::/64"
    listed = dict(UNIQUE, **{"auto-prefixes": "disable"})
    old = dict(listed, prefix=[onlink(old_prefix)])
    new = dict(listed, prefix=[onlink(new_prefix)])
    new["route"] = [{"prefix": ROUTE2, "lifetime": "infinite"}]

    apply(leaf1, old)
    expect(check_onlink, h1, H1DEV, old_prefix)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    assert default_routers(h2, H2DEV) == []

    cap1, cap2 = Capture(h1, H1DEV), Capture(h2, H2DEV)
    bd100, bd200 = vpls(100, irb100("leaf1", new)), vpls(200)
    bd100["domain"][0]["evpn"]["vni"] = 200
    bd200["domain"][0]["evpn"]["vni"] = 100
    edit_ok(leaf1, "replace", ROOT, services(bd100, bd200))
    expect(
        check_ra_oper,
        leaf1,
        100,
        "sending",
        oper_device="vlan200",
        oper_source_address=there,
        oper_source_mac=any_mac(200),
        # what the hosts of vlan100 hold is no longer this router's to end
        pending_withdrawals=0,
        count=60,
    )
    expect(check_routers, h2, H2DEV, {there: any_mac(200)}, count=40)
    expect(check_route, h2, H2DEV, ROUTE2, [there])
    expect(check_onlink, h2, H2DEV, new_prefix)
    expect(check_routers, h1, H1DEV, routers("leaf2"), count=10)
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"))
    expect(check_onlink, h1, H1DEV, old_prefix, present=False)
    wait_sent(leaf1, 2)
    ras1, _ = cap1.stop()
    ras2, _ = cap2.stop()
    assert check_paced(ras1) is None and check_paced(ras2) is None
    assert check_no_repeats(ras1) is None and check_no_repeats(ras2) is None

    # the old link: one final advertisement, nothing of the new content
    last = [r for r in ras1 if r["src"] == here and r["lifetime"] == 0]
    assert len(last) == 1 and is_final(last[0]), ras1
    assert last[0]["routes"] == [(ROUTE, 0, 0)], last
    assert last[0]["prefixes"] == [(old_prefix, 1, 0, 0, 0)], last
    assert not names(ras1, new_prefix, ROUTE2), ras1
    assert not [r for r in ras1 if r["src"] == there], ras1
    assert check_onlink(h1, H1DEV, new_prefix, present=False) is None
    assert check_route(h1, H1DEV, ROUTE2, []) is None
    # the new link: the new content, nothing of the old one in any form
    mine = [r for r in ras2 if r["src"] == there]
    assert mine and not names(ras2, old_prefix, ROUTE), ras2
    for r in mine:
        assert r["prefixes"] == [(new_prefix, 1, 0, 0xFFFFFFFF, 604800)], r
        assert r["routes"] == [(ROUTE2, 0, 0xFFFFFFFF)], r
        assert not withdrawn(r), r
    assert check_onlink(h2, H2DEV, old_prefix, present=False) is None
    assert check_route(h2, H2DEV, ROUTE, []) is None

    # and back
    cap1, cap2 = Capture(h1, H1DEV), Capture(h2, H2DEV)
    apply(leaf1, old)
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_onlink, h1, H1DEV, old_prefix)
    expect(
        lambda: None if default_routers(h2, H2DEV) == [] else default_routers(h2, H2DEV)
    )
    expect(check_route, h2, H2DEV, ROUTE2, [])
    expect(check_onlink, h2, H2DEV, new_prefix, present=False)
    wait_sent(leaf1, 2)
    ras1, _ = cap1.stop()
    ras2, _ = cap2.stop()
    last = [r for r in ras2 if r["src"] == there and r["lifetime"] == 0]
    assert len(last) == 1 and is_final(last[0]), ras2
    assert last[0]["routes"] == [(ROUTE2, 0, 0)], last
    assert last[0]["prefixes"] == [(new_prefix, 1, 0, 0, 0)], last
    assert not names(ras2, old_prefix, ROUTE), ras2
    assert not names(ras1, new_prefix, ROUTE2), ras1

    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_onlink, h1, H1DEV, old_prefix, present=False)


ND = "no ipv6 nd suppress-ra\nipv6 nd ra-interval 3\nipv6 nd ra-lifetime %d\n"
ND_OFF = "ipv6 nd suppress-ra\nno ipv6 nd ra-lifetime\nno ipv6 nd ra-interval\n"


def nd(leaf, dev, lifetime, vrf="t10"):
    "Switch 'ipv6 nd' advertisements of an interface on, or off with None."
    where = "interface %s vrf %s" % (dev, vrf) if vrf else "interface %s" % dev
    config(
        leaf,
        "configure terminal\n%s\n" % where + (ND % lifetime if lifetime else ND_OFF),
    )


def nd_sent(leaf, dev):
    "How many advertisements the interface's own 'ipv6 nd' has sent."
    return leaf.vtysh_cmd("show interface %s json" % dev, isjson=True)[dev].get(
        "ndRouterAdvertisementsSent", 0
    )


def router_lifetimes(host, dev, gateway):
    "What is left of the lifetime of the host's default routes through gateway."
    out = json.loads(host.cmd_raises("ip -6 -j route show default dev %s" % dev))
    return [r.get("expires") for r in out if r.get("gateway") == gateway]


def test_a_bridge_domain_that_moves_gives_its_svi_back():
    """'ipv6 nd' is configured on both SVIs of leaf1 and rests on vlan100,
    where the IRB's router is. vlan200 is down when one commit swaps the
    VNIs. bd100's SVI is vlan200 now, which cannot send, so the IRB reads
    not-bound. vlan100 is no longer its link: the interface advertises
    there at once and h1 has its router. When vlan200 comes up it is the
    IRB's from the first moment: h2 never hears the interface's
    lifetime."""
    tgen = _tgen()
    h1, h2, leaf1 = (tgen.gears[n] for n in ("h1", "h2", "leaf1"))
    here, both = kernel_ll("leaf1"), routers(*LEAVES)

    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=40)
    expect(check_routers, h1, H1DEV, both, count=40)
    nd(leaf1, "vlan100", 77)
    nd(leaf1, "vlan200", 78)
    leaf1.cmd_raises("ip link set vlan200 down")

    cap = Capture(h1, H1DEV)
    bd100, bd200 = vpls(100, irb100("leaf1", dict(UNIQUE))), vpls(200)
    bd100["domain"][0]["evpn"]["vni"] = 200
    bd200["domain"][0]["evpn"]["vni"] = 100
    edit_ok(leaf1, "replace", ROOT, services(bd100, bd200))
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    expect(
        lambda: None
        if [t for t in router_lifetimes(h1, H1DEV, here) if t and t <= 77]
        else "h1 default route through leaf1: %s" % router_lifetimes(h1, H1DEV, here),
        count=20,
    )
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == here]
    # the IRB's goodbye, then the interface's own
    last = [r for r in ras if is_final(r)]
    assert len(last) == 1, ras
    after = [r for r in ras if r["time"] > last[0]["time"]]
    assert after and all(r["lifetime"] == 77 for r in after), ras

    cap = Capture(h2, H2DEV)
    leaf1.cmd_raises("ip link set vlan200 up")
    leaf1.cmd_raises("ip addr replace %s/64 dev vlan200 nodad" % vip6(200))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan200", count=60)
    wait_sent(leaf1, 3)
    ras, _ = cap.stop()
    assert ras and not [r for r in ras if r["lifetime"] == 78], ras

    nd(leaf1, "vlan200", None)
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    nd(leaf1, "vlan100", None)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(
        lambda: None if default_routers(h2, H2DEV) == [] else default_routers(h2, H2DEV)
    )
    expect(check_vteps, tgen, count=60)


def test_a_down_vlan_interface_with_the_same_id_changes_nothing():
    """The bridge can carry a second VLAN interface with the same VLAN ID,
    an 802.1ad one next to the 802.1Q SVI. It is down. The bridge domain's
    SVI is still the one that works: leaf1 goes on advertising from it, h1
    keeps its router, and leaf2 keeps the EVPN routes of leaf1's unique
    MAC and address."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    both = routers(*LEAVES)
    mac, address = unique_mac("leaf1", 100), unique_ip6("leaf1", 100)

    def peer_has_routes():
        if not zebra_mac(leaf2, 100, mac):
            return "leaf2 has no EVPN MAC %s" % mac
        if not zebra_neigh(leaf2, 100, address):
            return "leaf2 has no EVPN neighbor %s" % address
        return None

    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=40)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(peer_has_routes, count=40)

    leaf1.cmd_raises(
        "ip link add link bridge name vlan100ad type vlan proto 802.1ad id 100"
    )
    wait_sent(leaf1, 3)
    assert check_ra_oper(leaf1, 100, "sending", oper_device="vlan100") is None
    assert peer_has_routes() is None
    assert check_default_routes(h1, H1DEV, both) is None
    # and once more: the sibling is added to zebra's list a second time
    leaf1.cmd_raises("ip link del vlan100ad")
    leaf1.cmd_raises(
        "ip link add link bridge name vlan100ad type vlan proto 802.1ad id 100"
    )
    wait_sent(leaf1, 3)
    assert check_ra_oper(leaf1, 100, "sending", oper_device="vlan100") is None
    assert peer_has_routes() is None
    leaf1.cmd_raises("ip link del vlan100ad")
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_ipv6_nd_stays_quiet_when_the_svi_comes_back():
    """The IRB's router is switched off and 'ipv6 nd' is configured on
    leaf1's SVI, where it rests. The SVI goes down, next to a second VLAN
    interface with the same VLAN ID in the same VRF that is down too: with
    two candidates zebra cannot tell which one the bridge domain's SVI
    will be. When the SVI comes back, with a link-local that is usable at
    once, zebra matches it to the bridge domain before the interface
    sends anything of its own: h1 hears no advertisement of the interface
    and has no router at leaf1. Only without router-advertisement does
    the interface advertise."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)

    apply(leaf1, dict(UNIQUE, **{"admin-state": "disable"}))
    expect(check_ra_oper, leaf1, 100, "disabled", oper_device=None)
    expect(check_default_routes, h1, H1DEV, routers("leaf2"), count=10)
    nd(leaf1, "vlan100", 77)
    # no duplicate address detection and no wait before it: the
    # link-local is usable the moment the SVI is up
    leaf1.cmd_raises("sysctl -w net.ipv6.conf.vlan100.dad_transmits=0")
    leaf1.cmd_raises("sysctl -w net.ipv6.conf.vlan100.router_solicitation_delay=0")
    leaf1.cmd_raises(
        "ip link add link bridge name vlan100ad type vlan proto 802.1ad id 100"
    )
    leaf1.cmd_raises("ip link set vlan100ad master t10")
    leaf1.cmd_raises("ip link set vlan100 down")

    cap = Capture(h1, H1DEV)
    svi_back(leaf1)
    expect(check_vteps, tgen, count=60)
    wait_sent(leaf2, 3)
    ras, _ = cap.stop()
    assert ras and not [r for r in ras if r["lifetime"] == 77], ras
    assert not [r for r in ras if r["src"] == mine], ras
    assert check_default_routes(h1, H1DEV, routers("leaf2")) is None

    # without router-advertisement the SVI is the interface's
    apply(leaf1, None)
    expect(
        lambda: None
        if [t for t in router_lifetimes(h1, H1DEV, mine) if t and t <= 77]
        else "h1 default route through leaf1: %s" % router_lifetimes(h1, H1DEV, mine),
        count=20,
    )

    leaf1.cmd_raises("ip link del vlan100ad")
    leaf1.cmd_raises("sysctl -w net.ipv6.conf.vlan100.dad_transmits=1")
    leaf1.cmd_raises("sysctl -w net.ipv6.conf.vlan100.router_solicitation_delay=1")
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    nd(leaf1, "vlan100", None)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_a_tunnel_over_the_svi_is_not_the_bridge_domain():
    """The IRB's router advertisements silence 'ipv6 nd' on the SVI and on
    the macvlans on it: their hosts are the bridge domain's. A GRETAP
    tunnel that only uses the SVI as its transport has hosts of its own,
    and 'ipv6 nd' on it goes on. h1 is the far end of such a tunnel and
    keeps hearing its lifetime there, while the macvlan's lifetime never
    shows on the bridge domain."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    ends = (unique_ip("leaf1", 100), HOSTS["h1"]["ip"])

    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=40)
    leaf1.cmd_raises(
        "ip link add gt100 type gretap local %s remote %s dev vlan100" % ends
    )
    leaf1.cmd_raises("ip link set gt100 up")
    h1.cmd_raises(
        "ip link add gt100 type gretap local %s remote %s dev %s"
        % (ends[1], ends[0], H1DEV)
    )
    h1.cmd_raises("ip link set gt100 up")
    nd(leaf1, "gt100", 79, vrf=None)
    nd(leaf1, "gw100b", 78)

    inside, outside = Capture(h1, "gt100"), Capture(h1, H1DEV)
    base = nd_sent(leaf1, "gt100")
    expect(
        lambda: None
        if nd_sent(leaf1, "gt100") >= base + 3
        else nd_sent(leaf1, "gt100"),
        count=30,
    )
    wait_sent(leaf1, 2)
    ras, _ = inside.stop()
    assert ras and {r["lifetime"] for r in ras} == {79}, ras
    ras, _ = outside.stop()
    assert ras and not [r for r in ras if r["lifetime"] in (78, 79)], ras

    nd(leaf1, "gt100", None, vrf=None)
    nd(leaf1, "gw100b", None)
    leaf1.cmd_raises("ip link del gt100")
    h1.cmd_raises("ip link del gt100")


def test_a_router_that_was_down_ends_at_its_old_address():
    """leaf1's SVI is down, so its router cannot say goodbye, and h1
    keeps it and the route through it. While it is down a commit gives
    the router another link-local, and the old one is taken off the SVI.
    When the SVI is back leaf1 first ends the router at the old address,
    from that address although the SVI no longer has it, and h1 drops it
    and its route. Then the router at the new address starts."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    old, new = kernel_ll("leaf1"), "fe80::f00:0:0:11"
    both = routers(*LEAVES)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)

    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    apply(leaf1, dict(UNIQUE), unique_link_local=new)
    assert check_default_routes(h1, H1DEV, both) is None
    assert check_route(h1, H1DEV, ROUTE, both) is None

    cap = Capture(h1, H1DEV)
    # up without the kernel's link-local: only the new one
    leaf1.cmd_raises("ip link set vlan100 addrgenmode none")
    leaf1.cmd_raises("ip link set vlan100 up")
    leaf1.cmd_raises(
        "ip addr replace %s/64 dev vlan100 nodad" % unique_ip6("leaf1", 100)
    )
    addr(leaf1, "vlan100", new + "/64")
    expect(
        check_ra_oper,
        leaf1,
        100,
        "sending",
        oper_device="vlan100",
        oper_source_address=new,
        count=60,
    )
    want = {new: unique_mac("leaf1", 100)}
    want.update(routers("leaf2"))
    expect(check_routers, h1, H1DEV, want, count=10)
    expect(check_route, h1, H1DEV, ROUTE, [new] + list(routers("leaf2")))
    wait_sent(leaf1, 1)
    ras, _ = cap.stop()
    last = [r for r in ras if r["src"] == old]
    assert len(last) == 1 and is_final(last[0]), ras
    assert last[0]["routes"] == [(ROUTE, 0, 0)], last
    assert last[0]["smac"] == unique_mac("leaf1", 100), last
    first = [r for r in ras if r["src"] == new]
    assert first and first[0]["time"] > last[0]["time"], ras
    expect(check_vteps, tgen, count=60)

    # back to the kernel's link-local
    leaf1.cmd_raises("ip link set vlan100 addrgenmode eui64")
    addr(leaf1, "vlan100", old + "/64")
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_source_address=old)
    addr(leaf1, "vlan100", new + "/64", add=False)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_a_router_that_was_down_ends_at_an_address_the_device_keeps():
    """As the test before, but the SVI keeps the old link-local, in use
    again before the new one is there, and has 'ipv6 nd' configured. That
    rests on a bridge domain with router-advertisement, so nobody
    advertises the old address meanwhile, and when the IRB takes the SVI
    for the new address the old one says goodbye first, with the route h1
    has through it. h1 has the route through the new address only."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    old, new = kernel_ll("leaf1"), "fe80::f00:0:0:11"
    both = routers(*LEAVES)
    own = "configure terminal\ninterface vlan100 vrf t10\n"
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)

    config(
        leaf1,
        own + "no ipv6 nd suppress-ra\nipv6 nd ra-interval 3\nipv6 nd ra-lifetime 77\n",
    )
    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    apply(leaf1, dict(UNIQUE), unique_link_local=new)

    def old_in_use():
        out = json.loads(leaf1.cmd_raises("ip -6 -j addr show dev vlan100"))
        for a in out[0].get("addr_info", []):
            if a.get("local") == old and not a.get("tentative"):
                return None
        return "%s is not in use on vlan100: %s" % (old, out)

    cap = Capture(h1, H1DEV)
    svi_back(leaf1)
    expect(old_in_use, count=30)
    expect(check_ra_oper, leaf1, 100, "no-source-address", oper_device=None)
    addr(leaf1, "vlan100", new + "/64")
    expect(
        check_ra_oper,
        leaf1,
        100,
        "sending",
        oper_device="vlan100",
        oper_source_address=new,
        count=60,
    )
    want = {new: unique_mac("leaf1", 100)}
    want.update(routers("leaf2"))
    expect(check_routers, h1, H1DEV, want, count=10)
    expect(check_route, h1, H1DEV, ROUTE, [new] + list(routers("leaf2")))
    wait_sent(leaf1, 1)
    ras, _ = cap.stop()
    # one packet from the old address: its goodbye. The interface's own
    # configuration sent nothing from it, nor from anywhere
    from_old = [r for r in ras if r["src"] == old]
    assert len(from_old) == 1 and is_final(from_old[0]), ras
    assert from_old[0]["routes"] == [(ROUTE, 0, 0)], from_old
    assert not [r for r in ras if r["lifetime"] == 77], ras
    expect(check_vteps, tgen, count=60)

    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_source_address=old)
    addr(leaf1, "vlan100", new + "/64", add=False)
    config(
        leaf1,
        own + "ipv6 nd suppress-ra\nno ipv6 nd ra-lifetime\nno ipv6 nd ra-interval\n",
    )
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_a_router_leaves_with_more_routes_than_one_advertisement_holds():
    """leaf1 advertises 60 routes, a commit replaces them by 60 others,
    and before the old ones are withdrawn three times leaf1 stops. h1
    holds 120 routes through it, more than one advertisement can end: the
    final one takes two packets, and h1 has no route through leaf1 left."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    mine = kernel_ll("leaf1")

    def routes(group):
        return ["2001:db8:%x::/48" % (group << 8 | i) for i in range(60)]

    def through_leaf1():
        out = h1.cmd_raises("ip -6 route show dev %s proto ra via %s" % (H1DEV, mine))
        return [line.split()[0] for line in out.splitlines() if "/48" in line]

    def has(want):
        got = sorted(through_leaf1())
        return None if got == sorted(want) else "h1 routes through leaf1: %s" % got

    first, second = routes(0xE0), routes(0xE1)
    many = dict(LASTING, source={"unique": [None]})
    many["route"] = [{"prefix": p, "lifetime": "infinite"} for p in first]
    apply(leaf1, many)
    expect(has, first)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    cap = Capture(h1, H1DEV)
    many["route"] = [{"prefix": p, "lifetime": "infinite"} for p in second]
    apply(leaf1, many)
    # h1 has the new routes: leaf1 holds 120 now, and 60 of them are on their way out
    expect(lambda: None if set(second) <= set(through_leaf1()) else through_leaf1())
    assert ra_oper(leaf1, 100)["pending-withdrawals"] > 0
    apply(leaf1, dict(many, **{"admin-state": "disable"}))
    expect(check_ra_oper, leaf1, 100, "disabled", oper_device=None)
    expect(has, [])
    ras, _ = cap.stop()
    last = [r for r in ras if r["src"] == mine and is_final(r)]
    assert len(last) == 2, last
    ended = {r[0] for packet in last for r in packet["routes"]}
    # every route of the configuration, and every older one not yet
    # withdrawn three times: more than the 90 one packet holds
    assert set(second) <= ended <= set(first + second) and len(ended) > 90, ended
    assert all(r[2] == 0 for packet in last for r in packet["routes"]), last
    assert last[1]["time"] - last[0]["time"] < 1, last

    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))


def test_a_router_that_is_no_default_router_leaves_a_link():
    """leaf1's unique router is no default router: router-lifetime 0, an
    on-link prefix that never runs out, no route. One commit moves it to
    the other bridge domain and takes the prefix out, and vlan100 stays
    up. The router has no route to end, yet its final advertisement goes
    out on the old link and withdraws the prefix: h1 no longer has it
    on-link."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    here, there = kernel_ll("leaf1"), eui64_ll(any_mac(200))
    prefix = "2001:db8:a300::/64"
    quiet = dict(FAST, source={"unique": [None]})
    quiet.update({"router-lifetime": 0, "auto-prefixes": "disable"})

    apply(leaf1, dict(quiet, prefix=[onlink(prefix)]))
    expect(check_onlink, h1, H1DEV, prefix)
    expect(check_routers, h1, H1DEV, routers("leaf2"), count=10)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    cap = Capture(h1, H1DEV)
    bd100, bd200 = vpls(100, irb100("leaf1", quiet)), vpls(200)
    bd100["domain"][0]["evpn"]["vni"] = 200
    bd200["domain"][0]["evpn"]["vni"] = 100
    edit_ok(leaf1, "replace", ROOT, services(bd100, bd200))
    expect(
        check_ra_oper,
        leaf1,
        100,
        "sending",
        oper_device="vlan200",
        oper_source_address=there,
        pending_withdrawals=0,
        count=60,
    )
    expect(check_onlink, h1, H1DEV, prefix, present=False)
    wait_sent(leaf1, 1)
    ras, _ = cap.stop()
    mine = [r for r in ras if r["src"] == here]
    last = [r for r in mine if is_final(r)]
    assert len(last) == 1 and last == mine[-1:], mine
    assert last[0]["prefixes"] == [(prefix, 1, 0, 0, 0)], last
    assert not last[0]["routes"] and not last[0]["rdnss"], last
    assert (last[0]["hop"], last[0]["mtu"]) == (0, None), last

    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))


def test_a_router_stops_with_more_to_drop_than_one_packet_holds():
    """leaf1 advertises 30 prefixes, each on-link and a source of
    addresses. One commit takes them all out and switches the router off:
    h1 is to drop the default route and 60 things more, 32 octets each,
    and 45 fit one packet. The final advertisement takes two packets and
    names every prefix both ways, and leaf1 owes nothing after it. h1 has
    none of the prefixes on-link, and the prefix that is still in the
    configuration stays."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    mine = kernel_ll("leaf1")
    prefixes = ["2001:db8:b%02x::/64" % i for i in range(30)]

    def onlink_now():
        out = json.loads(h1.cmd_raises("ip -6 -j route show dev %s" % H1DEV))
        return {r["dst"] for r in out if "gateway" not in r and "nexthops" not in r}

    def has(want):
        got = onlink_now() & set(prefixes)
        return None if got == set(want) else "h1 on-link: %s" % sorted(got)

    many = dict(LASTING, source={"unique": [None]})
    apply(leaf1, dict(many, prefix=[{"prefix": p} for p in prefixes]))
    expect(has, prefixes)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    cap = Capture(h1, H1DEV)
    apply(leaf1, dict(many, **{"admin-state": "disable"}))
    expect(
        check_ra_oper, leaf1, 100, "disabled", oper_device=None, pending_withdrawals=0
    )
    expect(has, [])
    assert PREFIX100 in onlink_now()
    expect(check_routers, h1, H1DEV, routers("leaf2"), count=10)
    ras, _ = cap.stop()
    assert check_no_repeats(ras) is None
    last = [r for r in ras if r["src"] == mine and is_final(r)]
    assert len(last) == 2, last
    assert [len(r["prefixes"]) for r in last] == [45, 15], last
    ended = [p for r in last for p in r["prefixes"]]
    want = [(p, 1, 0, 0, 0) for p in prefixes] + [(p, 0, 1, 0, 0) for p in prefixes]
    assert sorted(ended) == sorted(want), ended
    assert last[1]["time"] - last[0]["time"] < 1, last
    h1.run("ip -6 addr flush dev %s scope global deprecated" % H1DEV)

    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))


def test_a_router_stopped_while_it_was_down_says_nothing_later():
    """leaf1's SVI is down when a commit switches its router off. Nothing
    reaches h1 then, and leaf1 says nothing when the SVI is back either: a
    node speaks to hosts only while it advertises on their link. h1 keeps
    the router and the route. leaf1 still knows what h1 holds: switched on
    again without the route it goes on as the router it was, with no
    goodbye, and withdraws the route."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    no_route = dict(UNIQUE)
    del no_route["route"]

    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    apply(leaf1, dict(UNIQUE, **{"admin-state": "disable"}))

    cap = Capture(h1, H1DEV)
    svi_back(leaf1)
    expect(check_ra_oper, leaf1, 100, "disabled", oper_device=None)
    expect(check_vteps, tgen, count=60)
    wait_sent(leaf2, 2)
    ras, _ = cap.stop()
    assert not [r for r in ras if r["src"] == mine], ras
    assert check_default_routes(h1, H1DEV, both) is None
    assert check_route(h1, H1DEV, ROUTE, both) is None

    cap = Capture(h1, H1DEV)
    apply(leaf1, no_route)
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"))
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == mine]
    assert not [r for r in ras if is_final(r)], ras
    told = [withdrawn(r) for r in ras if withdrawn(r)]
    assert told == [{"routes": [ROUTE]}] * 3, ras
    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_a_prefix_back_in_the_configuration_is_not_withdrawn():
    """leaf1's SVI is down when a commit takes an on-link prefix out, and
    a second one puts it back and switches the router off. leaf1 owes
    nothing for the prefix any more, and says nothing when the SVI is
    back: h1 keeps it. leaf1 still knows that h1 has it: switched on again
    without the prefix, it withdraws it."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    prefix = "2001:db8:a400::/64"
    with_prefix = dict(UNIQUE, prefix=[onlink(prefix)])

    apply(leaf1, with_prefix)
    expect(check_onlink, h1, H1DEV, prefix)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "not-bound", pending_withdrawals=1)
    apply(leaf1, dict(with_prefix, **{"admin-state": "disable"}))
    expect(check_ra_oper, leaf1, 100, "disabled", pending_withdrawals=0)

    cap = Capture(h1, H1DEV)
    svi_back(leaf1)
    expect(check_vteps, tgen, count=60)
    wait_sent(leaf2, 2)
    ras, _ = cap.stop()
    assert not [r for r in ras if r["src"] == mine], ras
    assert check_onlink(h1, H1DEV, prefix) is None
    assert check_route(h1, H1DEV, ROUTE, both) is None

    cap = Capture(h1, H1DEV)
    apply(leaf1, dict(UNIQUE))
    expect(check_onlink, h1, H1DEV, prefix, present=False)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)
    ras, _ = cap.stop()
    told = [withdrawn(r) for r in ras if r["src"] == mine and withdrawn(r)]
    assert told == [{"prefixes": [(prefix, 1, 0)]}] * 3, ras


def test_removed_configuration_forgets_what_hosts_hold():
    """What leaf1 knows of its hosts lives with router-advertisement.
    leaf1's SVI is down when a commit takes an on-link prefix out. Then
    router-advertisement is removed and made again, switched off and with
    the prefix. When the SVI is back leaf1 says nothing, and h1 keeps the
    prefix, the router and the route. Switched on without the prefix,
    leaf1 does not withdraw it: it never sent it in this life. The way the
    guide names takes it from h1: the prefix at lifetime 0, then out."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    prefix = "2001:db8:a600::/64"
    with_prefix = dict(UNIQUE, prefix=[onlink(prefix)])

    apply(leaf1, with_prefix)
    expect(check_onlink, h1, H1DEV, prefix)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "not-bound", pending_withdrawals=1)
    apply(leaf1, None)
    apply(leaf1, dict(with_prefix, **{"admin-state": "disable"}))
    expect(check_ra_oper, leaf1, 100, "disabled", pending_withdrawals=0)

    cap = Capture(h1, H1DEV)
    svi_back(leaf1)
    expect(check_vteps, tgen, count=60)
    wait_sent(leaf2, 2)
    ras, _ = cap.stop()
    assert not [r for r in ras if r["src"] == mine], ras
    assert check_onlink(h1, H1DEV, prefix) is None
    assert check_default_routes(h1, H1DEV, both) is None
    assert check_route(h1, H1DEV, ROUTE, both) is None

    cap = Capture(h1, H1DEV)
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    wait_sent(leaf1, 3)
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == mine]
    assert ras and not [r for r in ras if withdrawn(r) or is_final(r)], ras
    assert not names(ras, prefix), ras
    assert check_onlink(h1, H1DEV, prefix) is None

    gone = {"prefix": prefix, "autonomous": "disable"}
    gone.update({"valid-lifetime": 0, "preferred-lifetime": 0})
    apply(leaf1, dict(UNIQUE, prefix=[gone]))
    expect(check_onlink, h1, H1DEV, prefix, present=False)
    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_ipv6_nd_rests_while_the_bridge_domain_has_router_advertisement():
    """'ipv6 nd' is configured on leaf1's SVI. The bridge domain has one
    router configuration, the IRB's: while that exists the interface
    advertises nothing, also when the IRB's router is switched off. Then
    h1 has no router at leaf1 at all. A commit that takes a prefix out of
    the IRB that is off sends nothing either. Only when
    router-advertisement is removed does the interface advertise, with its
    own lifetime, and it rests again when router-advertisement is back."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    own = "configure terminal\ninterface vlan100 vrf t10\n"
    prefix = "2001:db8:a500::/64"
    with_prefix = dict(UNIQUE, prefix=[onlink(prefix)])
    off = {"admin-state": "disable"}

    def lifetime_of_mine():
        out = json.loads(h1.cmd_raises("ip -6 -j route show default dev %s" % H1DEV))
        return [r.get("expires") for r in out if r.get("gateway") == mine]

    apply(leaf1, with_prefix)
    expect(check_onlink, h1, H1DEV, prefix)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    config(
        leaf1,
        own + "no ipv6 nd suppress-ra\nipv6 nd ra-interval 3\nipv6 nd ra-lifetime 77\n",
    )

    cap = Capture(h1, H1DEV)
    apply(leaf1, dict(with_prefix, **off))
    expect(check_ra_oper, leaf1, 100, "disabled", pending_withdrawals=0)
    expect(check_default_routes, h1, H1DEV, routers("leaf2"), count=10)
    apply(leaf1, dict(UNIQUE, **off))
    expect(check_ra_oper, leaf1, 100, "disabled", pending_withdrawals=1)
    wait_sent(leaf2, 3)
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == mine]
    # the IRB's goodbye is the last word from leaf1
    assert ras and is_final(ras[-1]), ras
    assert not [r for r in ras if is_final(r)][1:], ras
    assert not [r for r in ras if r["lifetime"] == 77], ras
    assert check_default_routes(h1, H1DEV, routers("leaf2")) is None
    assert check_onlink(h1, H1DEV, prefix) is None

    # switched on again the IRB withdraws the prefix, as the router it was
    apply(leaf1, dict(UNIQUE))
    expect(check_onlink, h1, H1DEV, prefix, present=False)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    # without router-advertisement the SVI is the interface's
    apply(leaf1, None)
    expect(
        lambda: None
        if [t for t in lifetime_of_mine() if t and t <= 77]
        else "h1 default route through leaf1: %s" % lifetime_of_mine(),
        count=20,
    )
    cap = Capture(h1, H1DEV)
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100")
    wait_sent(leaf1, 3)
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == mine]
    # the last three are the IRB's: nothing of the interface's after the claim
    assert [r["lifetime"] for r in ras[-3:]] == [9000] * 3, ras
    config(
        leaf1,
        own + "ipv6 nd suppress-ra\nno ipv6 nd ra-lifetime\nno ipv6 nd ra-interval\n",
    )
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_configured_link_local_is_the_source():
    """A link-local configured on the unique set is the source, although
    vlan100 also has the kernel's: every advertisement names its source
    address. Without the address on the device the node sends nothing."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    want = {unique_ll(n, 100): unique_mac(n, 100) for n in LEAVES}
    for name in LEAVES:
        leaf = tgen.gears[name]
        apply(
            leaf,
            with_source(FAST, "unique"),
            unique_link_local=unique_ll(name, 100),
        )
        expect(
            check_ra_oper,
            leaf,
            100,
            "no-source-address",
            "%s is not on vlan100" % unique_ll(name, 100),
        )
        addr(leaf, "vlan100", unique_ll(name, 100) + "/64")
        expect(
            check_ra_oper,
            leaf,
            100,
            "sending",
            oper_device="vlan100",
            oper_source_address=unique_ll(name, 100),
        )
    expect(check_routers, h1, H1DEV, want, count=40)
    cap = Capture(h1, H1DEV)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 2)
    ras, _ = cap.stop()
    assert {r["src"] for r in ras} == set(want), ras
    for name in LEAVES:
        addr(tgen.gears[name], "vlan100", unique_ll(name, 100) + "/64", add=False)


def test_source_names_one_of_several_anycast_sets():
    """With two anycast sets the configuration must name the source. The
    advertisements come from that set's device, MAC and link-local, and
    move with the choice."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    edit_refused(
        leaf1,
        "replace",
        ROOT,
        services(
            vpls(100, irb100("leaf1", dict(FAST), second_set=True)),
            vpls(200, irb200(None)),
        ),
        "needs a source",
        ROOT,
    )
    for source, dev, ll, mac in (
        ("gw2", "gw100b", VLLB, VMAC6B),
        ("gw", "gw100v6", VLL, VMAC6),
    ):
        for name in LEAVES:
            apply(tgen.gears[name], with_source(FAST, source), second_set=True)
        for name in LEAVES:
            expect(
                check_ra_oper,
                tgen.gears[name],
                100,
                "sending",
                oper_device=dev,
                oper_source_address=ll,
                oper_source_mac=mac,
            )
        # the routers of before run out: nothing of an anycast set says goodbye
        expect(check_routers, h1, H1DEV, {ll: mac}, count=60)


def test_external_vrrp_only_the_active_node_sends():
    """With redundancy-mode external-vrrp the node whose device has the
    set's addresses sends, the other one reads standby. When the addresses
    move the advertisements move with them, nobody announces a departure
    and h1 keeps its one router."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST), external=True)
    expect(check_routers, h1, H1DEV, {VLL: VMAC6}, count=60)
    cap = Capture(h1, H1DEV)

    def hold(leaf, has):
        "Give the leaf's device the set's IPv6 addresses, or take them."
        for a in (VLL + "/64", vip6(100) + "/128"):
            addr(leaf, "gw100v6", a, add=has)

    def only(active, standby):
        expect(check_ra_oper, active, 100, "sending", oper_device="gw100v6")
        expect(
            check_ra_oper,
            standby,
            100,
            "standby",
            "gw100v6 has none of the set's IPv6 addresses",
            oper_device=None,
        )
        sent = ra_sent(standby, 100)
        wait_sent(active, 2)
        assert ra_sent(standby, 100) == sent
        expect(check_routers, h1, H1DEV, {VLL: VMAC6})

    hold(leaf2, False)
    only(leaf1, leaf2)
    hold(leaf1, False)
    hold(leaf2, True)
    only(leaf2, leaf1)
    ras, _ = cap.stop()
    assert ras and not [r for r in ras if r["lifetime"] == 0], ras

    # both active again, as all-active nodes
    hold(leaf1, True)
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
        expect(check_ra_oper, tgen.gears[name], 100, "sending", oper_device="gw100v6")


def test_external_vrrp_standby_keeps_its_link_local():
    """The usual external-vrrp layout: the set's link-local is auto, every
    device keeps its own, and only the global address moves. The node
    with the address sends and answers solicitations, the other one reads
    standby and does neither. With the address on neither node nobody
    sends. Nobody announces a departure, h1 keeps the router."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    vip_addr = vip6(100) + "/128"
    for name in LEAVES:
        apply(tgen.gears[name], dict(LASTING), external=True, ll=None)
    for name in LEAVES:
        expect(
            check_ra_oper,
            tgen.gears[name],
            100,
            "sending",
            oper_device="gw100v6",
            oper_source_address=VLL,
        )
    expect(check_routers, h1, H1DEV, {VLL: VMAC6}, count=60)
    cap = Capture(h1, H1DEV)

    def solicited(answering):
        """h1 asks. The leaves in answering hear it and send one
        advertisement more. Returns what every leaf had sent before."""
        before = {n: ra_oper(tgen.gears[n], 100) for n in LEAVES}

        def answered():
            for n in answering:
                now = ra_oper(tgen.gears[n], 100)
                if now["solicits-received"] <= before[n]["solicits-received"]:
                    return "%s has not heard the solicitation" % n
                if now["sent"] <= before[n]["sent"]:
                    return "%s has not answered" % n
            return None

        solicit(h1, H1DEV, host_mac(h1))
        expect(answered)
        # a round trip to both leaves later the others had their chance too
        for n in LEAVES:
            expect(ping6, h1, "%s%%%s" % (kernel_ll(n), H1DEV))
        return before

    def silent(leaf, before):
        assert ra_sent(leaf, 100) == before[leaf.name]["sent"], leaf.name

    def standby(leaf):
        expect(
            check_ra_oper,
            leaf,
            100,
            "standby",
            "gw100v6 has none of the set's IPv6 addresses",
            oper_device=None,
        )

    # leaf1 has the address, leaf2 only its link-local
    addr(leaf2, "gw100v6", vip_addr, add=False)
    standby(leaf2)
    before = solicited(["leaf1"])
    wait_sent(leaf1, 2)
    silent(leaf2, before)

    # the address moves to leaf2
    addr(leaf1, "gw100v6", vip_addr, add=False)
    addr(leaf2, "gw100v6", vip_addr)
    standby(leaf1)
    expect(check_ra_oper, leaf2, 100, "sending", oper_source_address=VLL)
    before = solicited(["leaf2"])
    wait_sent(leaf2, 2)
    silent(leaf1, before)

    # neither has it
    addr(leaf2, "gw100v6", vip_addr, add=False)
    standby(leaf2)
    before = solicited([])
    for name in LEAVES:
        silent(tgen.gears[name], before)

    ras, _ = cap.stop()
    assert ras and not [r for r in ras if r["lifetime"] == 0], ras
    expect(check_routers, h1, H1DEV, {VLL: VMAC6})

    for name in LEAVES:
        addr(tgen.gears[name], "gw100v6", vip_addr)
        apply(tgen.gears[name], dict(FAST))
        expect(check_ra_oper, tgen.gears[name], 100, "sending", oper_device="gw100v6")


def test_retiring_a_router_that_moves_between_nodes():
    """With redundancy-mode external-vrrp leaf1 is active, and h1 has the
    default route and three routes that never run out through the shared
    router. The standby leaf2 never advertised any of them.

    One route is retired the way the guide says: its lifetime 0, kept in
    the configuration, the router lifetime and the second route unchanged.
    leaf2 gets that first and says nothing, also its count of
    advertisements to all nodes stands still. Then the addresses move to
    leaf2: its advertisements take that one route from h1 and leave the
    default route and the second route. The third route is taken straight
    out of both configurations instead: leaf2 never advertised it and
    leaf1 is silent, so h1 keeps it, as the guide says. leaf1 gets the
    commit last, as the standby, and its own count of what it owes stays.

    Then the whole router is retired: router-lifetime 0 and every route at
    lifetime 0, three advertisements to all nodes, and both switch off in
    silence."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    route3 = "2001:db8:f02::/48"
    infinite = 0xFFFFFFFF

    def routes(**lifetimes):
        named = {"one": ROUTE, "two": ROUTE2, "three": route3}
        return [{"prefix": named[k], "lifetime": v} for k, v in lifetimes.items()]

    serving = dict(
        LASTING, route=routes(one="infinite", two="infinite", three="infinite")
    )
    one_gone = dict(LASTING, route=routes(one=0, two="infinite"))
    retired = dict(FAST, route=routes(one=0, two=0, three=0))
    retired["router-lifetime"] = 0

    def hold(leaf, has):
        "Give the leaf's device the set's IPv6 addresses, or take them."
        for a in (VLL + "/64", vip6(100) + "/128"):
            addr(leaf, "gw100v6", a, add=has)

    def standby(leaf, **leaves):
        expect(check_ra_oper, leaf, 100, "standby", oper_device=None, **leaves)

    # leaf2 is the standby before the routes come: it never advertises them
    apply(leaf2, dict(FAST), external=True)
    hold(leaf2, False)
    standby(leaf2)
    for name in LEAVES:
        apply(tgen.gears[name], serving, external=True)
    standby(leaf2)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    expect(check_routers, h1, H1DEV, {VLL: VMAC6}, count=60)
    for route in (ROUTE, ROUTE2, route3):
        expect(check_route, h1, H1DEV, route, [VLL])

    # the standby first: it sends nothing, h1 keeps everything
    idle = ra_oper(leaf2, 100)
    apply(leaf2, one_gone, external=True)
    standby(leaf2)
    wait_sent_to_all(leaf1, 2)
    now = ra_oper(leaf2, 100)
    assert (now["sent"], now["sent-to-all-nodes"]) == (
        idle["sent"],
        idle["sent-to-all-nodes"],
    ), now
    assert check_default_routes(h1, H1DEV, {VLL: VMAC6}) is None
    assert check_route(h1, H1DEV, ROUTE, [VLL]) is None

    # the addresses move: leaf2 retires the one route and nothing else
    cap = Capture(h1, H1DEV)
    hold(leaf1, False)
    hold(leaf2, True)
    standby(leaf1)
    expect(check_ra_oper, leaf2, 100, "sending", oper_device="gw100v6")
    expect(check_route, h1, H1DEV, ROUTE, [])
    wait_sent_to_all(leaf2, 3)
    expect(check_routers, h1, H1DEV, {VLL: VMAC6})
    assert check_route(h1, H1DEV, ROUTE2, [VLL]) is None
    # taken straight out, and nobody who advertised it sends: h1 keeps it
    assert check_route(h1, H1DEV, route3, [VLL]) is None

    # the former active node last: it is silent, and its count is its own
    apply(leaf1, one_gone, external=True)
    standby(leaf1, pending_withdrawals=2)
    ras, _ = cap.stop()
    assert not [r for r in ras if is_final(r)], ras
    told = [r for r in ras if r["src"] == VLL and (ROUTE, 0, 0) in r["routes"]]
    assert len(told) >= 3, ras
    for r in told:
        assert r["lifetime"] == 9000 and r["slla"] == VMAC6, r
        assert sorted(r["routes"]) == [(ROUTE, 0, 0), (ROUTE2, 0, infinite)], r

    # the whole router
    apply(leaf2, retired, external=True)
    expect(lambda: None if default_routers(h1, H1DEV) == [] else "h1 has a router")
    for route in (ROUTE2, route3):
        expect(check_route, h1, H1DEV, route, [])
    wait_sent_to_all(leaf2, 3)
    apply(leaf1, retired, external=True)
    standby(leaf1)

    cap = Capture(h1, H1DEV)
    off = dict(retired, **{"admin-state": "disable"})
    for name in LEAVES:
        apply(tgen.gears[name], off, external=True)
        expect(check_ra_oper, tgen.gears[name], 100, "disabled", oper_device=None)
    ras, _ = cap.stop()
    assert not [r for r in ras if is_final(r)], ras
    assert default_routers(h1, H1DEV) == []

    # both active again, as all-active nodes
    hold(leaf1, True)
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
        expect(check_ra_oper, tgen.gears[name], 100, "sending", oper_device="gw100v6")
    expect(check_routers, h1, H1DEV, {VLL: VMAC6}, count=60)


def test_device_deleted_while_it_sends():
    """The macvlan that sends is deleted: the node reads no-device and
    sends nothing, and sends again from a new device with the set's MAC."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    leaf1.cmd_raises("ip link del gw100v6")
    expect(
        check_ra_oper,
        leaf1,
        100,
        "no-device",
        "no device with MAC %s" % VMAC6,
        oper_device=None,
    )
    sent = ra_sent(leaf1, 100)
    wait_sent(leaf2, 2)
    assert ra_sent(leaf1, 100) == sent
    gw100v6(leaf1)
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    wait_sent(leaf1, 2)


def test_anycast_on_the_svi_with_its_kernel_link_local():
    """The default layout: the anycast set is on the SVI and its
    link-local is auto, the one the kernel derives from the shared MAC.
    Both leaves send from vlan200 with that address, h2 has one router and
    an address from the listed prefix. There is no unique address, so the
    list is all the advertisements carry."""
    tgen = _tgen()
    h2 = tgen.gears["h2"]
    ll, mac = eui64_ll(any_mac(200)), any_mac(200)
    ra = dict(FAST, prefix=[{"prefix": PREFIX200}])
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST), ra)
    for name in LEAVES:
        expect(
            check_ra_oper,
            tgen.gears[name],
            200,
            "sending",
            oper_device="vlan200",
            oper_source_address=ll,
            oper_source_mac=mac,
        )
    expect(check_routers, h2, H2DEV, {ll: mac}, count=40)
    expect(check_slaac, h2, H2DEV, PREFIX200)
    cap = Capture(h2, H2DEV)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 2, vni=200)
    ras, _ = cap.stop()
    assert ras, ras
    for r in ras:
        got = content(r)
        assert (got["src"], got["smac"], got["slla"]) == (ll, mac, mac), got
        assert got["prefixes"] == [(PREFIX200, 1, 1, 2592000, 604800)], got


def test_svi_deleted_and_back():
    """The SVI that sends is deleted: the bridge domain has no SVI, the
    node reads not-bound. A new SVI is bound and sends again. What the
    node still owed the hosts of the old SVI, a prefix taken out while it
    was down, is forgotten when the SVI is deleted, not before, and the
    new SVI starts without it, also one that gets the old one's interface
    index at once."""
    tgen = _tgen()
    h2, leaf1, leaf2 = (tgen.gears[n] for n in ("h2", "leaf1", "leaf2"))
    listed = dict(FAST, prefix=[{"prefix": PREFIX200}])

    # what leaf1 owes the hosts of the SVI goes with the SVI
    leaf1.cmd_raises("ip link set vlan200 down")
    expect(check_ra_oper, leaf1, 200, "not-bound", oper_device=None)
    apply(leaf1, dict(FAST), dict(FAST))
    # the prefix as on-link and as a source of addresses
    expect(check_ra_oper, leaf1, 200, "not-bound", pending_withdrawals=2)
    leaf1.cmd_raises("ip link del vlan200")
    expect(
        check_ra_oper, leaf1, 200, "not-bound", oper_device=None, pending_withdrawals=0
    )
    sent = ra_sent(leaf1, 200)
    wait_sent(leaf2, 2, vni=200)
    assert ra_sent(leaf1, 200) == sent

    cap = Capture(h2, H2DEV)
    svi200(leaf1, kernel_link_local=False)
    expect(
        check_ra_oper,
        leaf1,
        200,
        "sending",
        oper_device="vlan200",
        oper_source_address=eui64_ll(any_mac(200)),
        pending_withdrawals=0,
    )
    wait_sent(leaf1, 3, vni=200)
    ras, _ = cap.stop()
    # leaf2 still has the prefix: nothing of what h2 hears withdraws anything
    assert ras and not [r for r in ras if withdrawn(r)], ras
    apply(leaf1, dict(FAST), listed)
    expect(check_ra_oper, leaf1, 200, "sending", pending_withdrawals=0, count=40)
    wait_sent(leaf1, 1, vni=200)

    # The same with a new SVI that has the old one's index before zebra
    # looks at the router advertisements again.
    index = leaf1.cmd_raises("cat /sys/class/net/vlan200/ifindex").strip()
    leaf1.cmd_raises("ip link set vlan200 down")
    expect(check_ra_oper, leaf1, 200, "not-bound", oper_device=None)
    apply(leaf1, dict(FAST), dict(FAST))
    expect(check_ra_oper, leaf1, 200, "not-bound", pending_withdrawals=2)
    cap = Capture(h2, H2DEV)
    # zebra stands still meanwhile and reads both kernel messages together
    pid = leaf1.cmd_raises("cat /var/run/frr/zebra.pid").strip()
    leaf1.cmd_raises(
        "kill -STOP %s; printf 'link del vlan200\\n"
        "link add link bridge name vlan200 index %s type vlan id 200\\n'"
        " | ip -batch -; rc=$?; kill -CONT %s; exit $rc" % (pid, index, pid)
    )
    assert leaf1.cmd_raises("cat /sys/class/net/vlan200/ifindex").strip() == index
    leaf1.cmd_raises("ip link set vlan200 address %s addrgenmode none" % any_mac(200))
    leaf1.cmd_raises("ip link set vlan200 master t10")
    leaf1.cmd_raises("sysctl -w net.ipv4.conf.vlan200.arp_ignore=1")
    leaf1.cmd_raises("ip link set vlan200 up")
    addr(leaf1, "vlan200", eui64_ll(any_mac(200)) + "/64")
    addr(leaf1, "vlan200", vip(200) + "/24")
    addr(leaf1, "vlan200", vip6(200) + "/64")
    local_fdb(leaf1, any_mac(200), 200)
    expect(
        check_ra_oper,
        leaf1,
        200,
        "sending",
        oper_device="vlan200",
        pending_withdrawals=0,
        count=60,
    )
    wait_sent(leaf1, 3, vni=200)
    ras, _ = cap.stop()
    assert ras and not [r for r in ras if withdrawn(r)], ras
    apply(leaf1, dict(FAST), listed)


def test_unique_source_on_a_macvlan():
    """In the default layout the unique set is a macvlan with a MAC of its
    own. With source unique each leaf sends from that macvlan, with the
    set's MAC and link-local, and with the prefix of the set's address
    although no prefix is listed. The anycast router of before runs out at
    h2, nobody ends it."""
    tgen = _tgen()
    h2 = tgen.gears["h2"]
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
    expect(check_routers, h2, H2DEV, want, count=60)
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


def test_a_commit_of_two_bridge_domains_looks_at_the_devices_once():
    """A commit that changes the router advertisements of both bridge
    domains makes zebra walk its interfaces once for the router
    advertisements and once for the routes, not once per bridge domain."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    log = os.path.join(leaf2.gearlogdir, "zebra.log")

    def walks():
        with open(log) as f:
            return f.read().count("frr-services: device snapshot")

    def settled():
        "The log stands still: read twice, one check apart."
        now = walks()
        last, settled.last = settled.last, now
        return None if now == last else "%d walks, was %d" % (now, last)

    settled.last = -1
    before = walks()
    slower = {"max-interval": 5, "min-interval": 3}
    edit_ok(
        leaf2,
        "replace",
        ROOT,
        services(
            vpls(100, irb100("leaf2", dict(slower))),
            vpls(200, irb200(dict(slower, prefix=[{"prefix": PREFIX200}]))),
        ),
    )
    expect(settled)
    assert 1 <= walks() - before <= 2, (before, walks())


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


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
