#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
EVPN advertisement of the IRB address sets of frr-services.

Two leaves and a spine route reflector without VNIs, which shows what each
leaf sends: a leaf's table also holds the other leaf's routes for the same
anycast MACs. Each
leaf has a VLAN-aware bridge, one VXLAN device
carrying VNI 100 (VLAN 100) and VNI 200 (VLAN 200), and VRF t10 holding the
SVIs. All three run bgpd --model: BGP, the domain and the bridge domains
are the YANG section of their frr.conf. The IRB of the bridge domains is
configured as frr-services JSON through the MD-CLI's edit command, zebra
advertises what the configuration asks for and the kernel confirms.

- VNI 100, unique-on-interface svi: vlan100 carries each leaf's unique MAC and
  address, the anycast set lives on the macvlan gw100 with the RFC 9135
  auto MAC 00:00:5e:00:01:01.
- VNI 200, anycast only: vlan200 carries the shared MAC and address on
  both leaves, with unsolicited neighbor learning.

Every IRB route carries the static flag (MAC Mobility sticky) and no
Default Gateway community.
"""

import json
import os
import re
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.evpn import evpn_verify_vni_remote_vteps
from lib.mgmt_edit import (
    config_loads_ok,
    edit_ok,
    edit_refused,
    edits_ok,
    edits_refused,
    vrf_edits,
)
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
VRF = "/frr-vrf:vrf"
VPLS = ROOT + "/vpls[name='{}']"

LEAF_LO = {"leaf1": "10.10.10.10", "leaf2": "10.30.30.30"}
UNIQUE_MAC = {"leaf1": "02:be:ef:00:01:64", "leaf2": "02:be:ef:00:02:64"}
UNIQUE_IP = {"leaf1": "10.0.100.11", "leaf2": "10.0.100.12"}
UNIQUE_IP6 = {"leaf1": "2001:db8:100::11", "leaf2": "2001:db8:100::12"}
VMAC4 = "00:00:5e:00:01:01"
VIP = "10.0.100.1"
ANY_MAC = "02:00:00:00:02:01"
ANY_IP = "10.0.200.1"


def build_topo(tgen):
    "Two leaves and the spine on one segment."
    switch = tgen.add_switch("s1")
    for name in ("leaf1", "leaf2", "spine"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


def config_dataplane(leaf):
    "VRF, VLAN-aware bridge, single VXLAN device, SVIs and the macvlan."
    name = leaf.name
    leaf.cmd_raises("ip link add t10 type vrf table 10")
    leaf.cmd_raises("ip link set t10 up")
    leaf.cmd_raises("ip link add bridge type bridge stp_state 0 vlan_filtering 1")
    leaf.cmd_raises("ip link set bridge type bridge mcast_snooping 0")
    leaf.cmd_raises("ip link set bridge up")
    leaf.cmd_raises(
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % LEAF_LO[name]
    )
    leaf.cmd_raises("ip link set vxlan0 master bridge addrgenmode none")
    leaf.cmd_raises("bridge link set dev vxlan0 vlan_tunnel on")
    leaf.cmd_raises("bridge link set dev vxlan0 learning off")
    leaf.cmd_raises("bridge vlan del vid 1 dev vxlan0")
    for vni in (100, 200):
        leaf.cmd_raises("bridge vlan add vid %d dev vxlan0" % vni)
        leaf.cmd_raises(
            "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vni, vni)
        )
        leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % vni)
        leaf.cmd_raises(
            "ip link add link bridge name vlan%d type vlan id %d" % (vni, vni)
        )
        leaf.cmd_raises("ip link set vlan%d master t10" % vni)
    leaf.cmd_raises("ip link set vxlan0 up")

    leaf.cmd_raises("ip link set vlan100 address %s" % UNIQUE_MAC[name])
    leaf.cmd_raises("ip addr add %s/24 dev vlan100" % UNIQUE_IP[name])
    leaf.cmd_raises("ip link set vlan100 up")
    leaf.cmd_raises("ip link add link vlan100 name gw100 type macvlan mode private")
    leaf.cmd_raises("ip link set gw100 address %s addrgenmode none" % VMAC4)
    leaf.cmd_raises("ip link set gw100 master t10")
    leaf.cmd_raises("ip addr add %s/32 dev gw100" % VIP)
    leaf.cmd_raises("ip link set gw100 up")

    leaf.cmd_raises("ip link set vlan200 address %s" % ANY_MAC)
    leaf.cmd_raises("ip addr add %s/24 dev vlan200" % ANY_IP)
    leaf.cmd_raises("ip link set vlan200 up")


def services(leaf):
    "The vrf entry T10 and the frr-services config of one leaf."
    return {
        "frr-vrf:vrf": [
            {"name": "default", "type": "underlay"},
            {"name": "T10", "type": "tenant", "linux-vrf": "t10"},
        ],
        MODULE: {
            "domain": [
                {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
            ],
            "vpls": [
                {
                    "name": "web",
                    "vrf": "T10",
                    "domain": [{"name": "dc", "evpn": {"vni": 100}}],
                    "irb": {
                        "dataplane": {"linux": {"unique-on-interface": "svi"}},
                        "unique": {"ipv4": {"address": [UNIQUE_IP[leaf] + "/24"]}},
                        "anycast": [{"name": "gw", "ipv4": [VIP]}],
                    },
                },
                {
                    "name": "app",
                    "vrf": "T10",
                    "domain": [{"name": "dc", "evpn": {"vni": 200}}],
                    "irb": {
                        "unsolicited-neighbor-learning": "enable",
                        "anycast": [{"name": "gw", "mac": ANY_MAC, "ipv4": [ANY_IP]}],
                    },
                },
            ],
        },
    }


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        if rname != "spine":
            config_dataplane(router)
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            extra_daemons=[("bgpd", "--model")],
        )
    # no periodic GC of the neighbors the nodes learn, whatever else runs
    # on the machine (topotest.neigh_gc_stale_time), and the kernel's
    # default reachable time wherever it runs (topotest.neigh_reachable_time)
    for gear in tgen.gears.values():
        topotest.neigh_gc_stale_time(gear)
        topotest.neigh_reachable_time(gear)
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# helpers
#


def set_leaf(leaf, vpls, path, value):
    """Set one leaf below a bridge domain with a merge. path is relative to
    the vpls, list entries are written name[key=value]."""
    node = value
    for part in reversed(path.split("/")):
        m = re.match(r"([^[]+)\[(\w+)=([^]]+)\]$", part)
        if m:
            entry = {m.group(2): m.group(3)}
            entry.update(node)
            node = {m.group(1): [entry]}
        else:
            node = {part: node}
    data = {MODULE: {"vpls": [dict({"name": vpls}, **node)]}}
    edit_ok(leaf, "merge", ROOT, data)


def vni_rd(leaf, vni):
    return leaf.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True)["rd"]


def route(dut, origin, vni, mac, ip=None, rd=None):
    """A type-2 route of origin as dut has it, looked up in the global table
    under origin's RD (imported routes are not in the per-VNI table), or
    None. rd is origin's RD of the VNI; without it origin is asked, which
    only works while the VNI exists on origin."""
    if rd is None:
        rd = vni_rd(origin, vni)
    cmd = "show bgp l2vpn evpn route rd %s mac %s" % (rd, mac)
    if ip:
        cmd += " ip %s" % ip
    try:
        return json.loads(dut.vtysh_cmd(cmd + " json")) or None
    except ValueError:
        return None


def check_route(dut, origin, vni, mac, ip, present, must=(), must_not=(), rd=None):
    """run_and_expect-compatible: the route is (not) there, and its
    attributes contain every string of must and none of must_not. Pass rd
    (read beforehand) when the VNI is removed on origin."""
    try:
        r = route(dut, origin, vni, mac, ip, rd)
    except (KeyError, ValueError) as err:
        return "no rd for vni %d on %s: %s" % (vni, origin.name, err)
    if (r is not None) != present:
        return "%s mac %s ip %s present=%s: %s" % (
            origin.name,
            mac,
            ip,
            r is not None,
            json.dumps(r),
        )
    text = json.dumps(r)
    for s in must:
        if s not in text:
            return "%s missing in %s" % (s, text)
    for s in must_not:
        if s in text:
            return "%s found in %s" % (s, text)
    return None


def expect(fn, *args, count=30, **kwargs):
    _, result = topotest.run_and_expect(
        partial(fn, *args, **kwargs), None, count=count, wait=1
    )
    assert result is None, result


def set_state(leaf, vpls, kind="unique", name=None):
    "The advertise-state and advertise-detail of a set, from get-data."
    out = json.loads(
        leaf.vtysh_cmd("show mgmt get-data %s with-config json" % VPLS.format(vpls))
    )
    for v in out.get(MODULE, {}).get("vpls", []):
        irb = v.get("irb", {})
        if kind == "unique":
            s = irb.get("unique", {})
        else:
            s = next((a for a in irb.get("anycast", []) if a["name"] == name), {})
        return s.get("advertise-state"), s.get("advertise-detail")
    return None, None


def check_set_state(leaf, vpls, state, kind="unique", name=None, detail=None):
    got, why = set_state(leaf, vpls, kind, name)
    if got != state or (detail and (not why or detail not in why)):
        return "%s %s: %s (%s)" % (vpls, kind, got, why)
    return None


STATIC = ("sticky MAC",)
NO_DGW = ("Default Gateway",)


#
# tests
#


def test_the_configuration_loads():
    "frr.conf, its YANG section with the BGP and EVPN tree included, loaded without a refusal."
    tgen = _tgen()
    for router in tgen.routers().values():
        config_loads_ok(router)


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs."
    tgen = _tgen()

    def check():
        for lname, peer in (("leaf1", "leaf2"), ("leaf2", "leaf1")):
            r = evpn_verify_vni_remote_vteps(
                tgen.gears[lname], [100, 200], [LEAF_LO[peer]]
            )
            if r is not None:
                return "%s: %s" % (lname, r)
        return None

    expect(check, count=60)


def test_services_config():
    """Both leaves take the frr-services config: the IRB of the bridge
    domains that frr.conf declares."""
    tgen = _tgen()
    for leaf in (tgen.gears["leaf1"], tgen.gears["leaf2"]):
        edits_ok(leaf, vrf_edits("merge", services(leaf.name)))


def test_unique_and_anycast_routes():
    """With unique-on-interface svi, leaf1 sends its unique MAC/IP and the anycast
    MAC/IP, both static and without the Default Gateway community. leaf2
    sends the same anycast route: its local path loses best selection to
    leaf1's (lower VTEP address), and bgpd keeps it anyway."""
    tgen = _tgen()
    leaf1, leaf2, spine = tgen.gears["leaf1"], tgen.gears["leaf2"], tgen.gears["spine"]
    expect(
        check_route,
        spine,
        leaf1,
        100,
        UNIQUE_MAC["leaf1"],
        UNIQUE_IP["leaf1"],
        True,
        STATIC,
        NO_DGW,
    )
    expect(check_route, spine, leaf1, 100, VMAC4, VIP, True, STATIC, NO_DGW)
    expect(check_route, spine, leaf2, 100, VMAC4, VIP, True, STATIC, NO_DGW)
    expect(check_set_state, leaf1, "web", "advertised")
    expect(check_set_state, leaf1, "web", "advertised", "anycast", "gw")


def test_anycast_only():
    """Anycast on the SVI: both leaves advertise the shared MAC/IP,
    each keeps its own local entry, and zebra enabled unsolicited neighbor
    learning on the SVI."""
    tgen = _tgen()
    leaf1, leaf2, spine = tgen.gears["leaf1"], tgen.gears["leaf2"], tgen.gears["spine"]
    expect(check_route, spine, leaf1, 200, ANY_MAC, ANY_IP, True, STATIC, NO_DGW)
    expect(check_route, spine, leaf2, 200, ANY_MAC, ANY_IP, True, STATIC, NO_DGW)
    for leaf in (leaf1, leaf2):
        mac = leaf.vtysh_cmd("show evpn mac vni 200 mac %s json" % ANY_MAC, isjson=True)
        info = mac.get(ANY_MAC, mac)
        assert info.get("type") == "local" and info.get("irb"), mac
        assert (
            leaf.cmd_raises("cat /proc/sys/net/ipv4/conf/vlan200/arp_accept").strip()
            == "2"
        )


def test_config_without_kernel_address():
    """A unique address only in the config is not advertised and shows as
    address-missing. Once the kernel has it, the route appears. Deleting the
    kernel address withdraws it again."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    edits_ok(
        leaf1,
        vrf_edits(
            "merge",
            {
                "frr-vrf:vrf": [{"name": "T10", "type": "tenant"}],
                MODULE: {
                    "vpls": [
                        {
                            "name": "web",
                            "vrf": "T10",
                            "irb": {
                                "unique": {
                                    "ipv6": {"address": [UNIQUE_IP6["leaf1"] + "/64"]}
                                }
                            },
                        }
                    ]
                },
            },
        ),
    )
    expect(check_set_state, leaf1, "web", "address-missing", detail=UNIQUE_IP6["leaf1"])
    assert (
        check_route(spine, leaf1, 100, UNIQUE_MAC["leaf1"], UNIQUE_IP6["leaf1"], False)
        is None
    )

    leaf1.cmd_raises("ip addr add %s/64 dev vlan100 nodad" % UNIQUE_IP6["leaf1"])
    expect(
        check_route, spine, leaf1, 100, UNIQUE_MAC["leaf1"], UNIQUE_IP6["leaf1"], True
    )
    expect(check_set_state, leaf1, "web", "advertised")

    leaf1.cmd_raises("ip addr del %s/64 dev vlan100" % UNIQUE_IP6["leaf1"])
    expect(
        check_route, spine, leaf1, 100, UNIQUE_MAC["leaf1"], UNIQUE_IP6["leaf1"], False
    )


def test_kernel_address_without_config():
    "An address only in the kernel is never advertised."
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    leaf1.cmd_raises("ip addr add 10.0.100.99/24 dev vlan100")
    expect(
        check_route, spine, leaf1, 100, UNIQUE_MAC["leaf1"], UNIQUE_IP["leaf1"], True
    )
    assert (
        check_route(spine, leaf1, 100, UNIQUE_MAC["leaf1"], "10.0.100.99", False)
        is None
    )
    leaf1.cmd_raises("ip addr del 10.0.100.99/24 dev vlan100")


def kernel_link_locals(leaf, dev):
    "The link-local addresses the kernel has on dev."
    out = json.loads(leaf.cmd_raises("ip -6 -j addr show dev %s scope link" % dev))
    return [
        a["local"]
        for i in out
        for a in i.get("addr_info", [])
        if a.get("family") == "inet6"
    ]


def unique_v6(leaf, ll=None, address=True):
    "Replace the IPv6 part of web's unique set."
    v6 = {}
    if address:
        v6["address"] = [UNIQUE_IP6[leaf.name] + "/64"]
    if ll is not None:
        v6["link-local"] = ll
    xpath = VPLS.format("web") + "/irb/unique/ipv6"
    edit_ok(leaf, "remove", xpath)
    if v6:
        set_leaf(leaf, "web", "irb/unique/ipv6", v6)


def test_link_local_auto():
    """link-local auto (the default) advertises the link-local the kernel
    gives the device carrying the set, but only while the set has an IPv6
    address. none stops it, an explicit link-local replaces it, and it is
    never reported missing."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    mac = UNIQUE_MAC["leaf1"]
    leaf1.cmd_raises("ip addr add %s/64 dev vlan100 nodad" % UNIQUE_IP6["leaf1"])

    def kernel_ll():
        lls = kernel_link_locals(leaf1, "vlan100")
        return None if lls else "no link-local on vlan100 yet"

    expect(kernel_ll)
    ll = kernel_link_locals(leaf1, "vlan100")[0]

    # IPv4-only set: the kernel link-local stays unadvertised
    unique_v6(leaf1, address=False)
    expect(check_route, spine, leaf1, 100, mac, UNIQUE_IP6["leaf1"], False)
    expect(check_set_state, leaf1, "web", "advertised")
    assert check_route(spine, leaf1, 100, mac, ll, False) is None

    # an IPv6 address: auto brings the kernel link-local along
    unique_v6(leaf1)
    expect(check_route, spine, leaf1, 100, mac, ll, True, STATIC, NO_DGW)
    expect(check_route, spine, leaf1, 100, mac, UNIQUE_IP6["leaf1"], True)
    expect(check_set_state, leaf1, "web", "advertised")

    # none: withdrawn, the global address stays
    unique_v6(leaf1, ll="none")
    expect(check_route, spine, leaf1, 100, mac, ll, False)
    expect(check_route, spine, leaf1, 100, mac, UNIQUE_IP6["leaf1"], True)
    expect(check_set_state, leaf1, "web", "advertised")

    # an explicit link-local the kernel lacks: missing, auto's one not sent
    unique_v6(leaf1, ll="fe80::11")
    expect(check_set_state, leaf1, "web", "address-missing", detail="fe80::11")
    assert check_route(spine, leaf1, 100, mac, ll, False) is None
    leaf1.cmd_raises("ip addr add fe80::11/64 dev vlan100 nodad")
    expect(check_route, spine, leaf1, 100, mac, "fe80::11", True, STATIC)
    expect(check_set_state, leaf1, "web", "advertised")
    assert check_route(spine, leaf1, 100, mac, ll, False) is None

    # back to auto: every kernel link-local of vlan100, fe80::11 included
    unique_v6(leaf1)
    expect(check_route, spine, leaf1, 100, mac, ll, True)
    expect(check_route, spine, leaf1, 100, mac, "fe80::11", True)
    leaf1.cmd_raises("ip addr del fe80::11/64 dev vlan100")
    expect(check_route, spine, leaf1, 100, mac, "fe80::11", False)
    expect(check_route, spine, leaf1, 100, mac, ll, True)
    expect(check_set_state, leaf1, "web", "advertised")
    leaf1.cmd_raises("ip addr del %s/64 dev vlan100" % UNIQUE_IP6["leaf1"])


def test_link_local_refused():
    "link-local takes auto, none or an fe80:: address."
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    data = {
        "frr-vrf:vrf": [{"name": "T10", "type": "tenant"}],
        MODULE: {
            "vpls": [
                {
                    "name": "web",
                    "vrf": "T10",
                    "irb": {"unique": {"ipv6": {"link-local": "2001:db8::1"}}},
                }
            ]
        },
    }
    edits_refused(leaf1, vrf_edits("merge", data), "fe80:: address", [ROOT, VRF])


def test_router_flag():
    """IPv6 routes carry the router flag only with advertise-router-flag
    enable."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    ip6 = UNIQUE_IP6["leaf1"]
    leaf1.cmd_raises("ip addr add %s/64 dev vlan100 nodad" % ip6)
    expect(
        check_route,
        spine,
        leaf1,
        100,
        UNIQUE_MAC["leaf1"],
        ip6,
        True,
        STATIC,
        ("Router Flag",),
    )
    set_leaf(leaf1, "web", "irb/advertise-router-flag", "enable")
    expect(
        check_route,
        spine,
        leaf1,
        100,
        UNIQUE_MAC["leaf1"],
        ip6,
        True,
        STATIC + ("Router Flag",),
    )
    edit_ok(leaf1, "remove", VPLS.format("web") + "/irb/advertise-router-flag")
    expect(
        check_route,
        spine,
        leaf1,
        100,
        UNIQUE_MAC["leaf1"],
        ip6,
        True,
        STATIC,
        ("Router Flag",),
    )


def test_device_down_and_protodown():
    """The anycast set follows its macvlan: down or protodown withdraws the
    routes, up brings them back."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    leaf1.cmd_raises("ip link set gw100 down")
    expect(check_route, spine, leaf1, 100, VMAC4, VIP, False)
    expect(check_set_state, leaf1, "web", "device-down", "anycast", "gw")
    leaf1.cmd_raises("ip link set gw100 up")
    expect(check_route, spine, leaf1, 100, VMAC4, VIP, True)

    leaf1.cmd_raises("ip link set gw100 protodown on")
    expect(check_route, spine, leaf1, 100, VMAC4, VIP, False)
    leaf1.cmd_raises("ip link set gw100 protodown off")
    expect(check_route, spine, leaf1, 100, VMAC4, VIP, True)


def anycast_peers(leaf, vpls, name):
    "The VTEPs that leaf shows as peers of an anycast set."
    out = json.loads(
        leaf.vtysh_cmd("show mgmt get-data %s with-config json" % VPLS.format(vpls))
    )
    sets = out[MODULE]["vpls"][0].get("irb", {}).get("anycast", [])
    found = next((a for a in sets if a["name"] == name), {})
    return sorted(peer["vtep"] for peer in found.get("peer", []))


def check_anycast_peers(leaf, vpls, name, want):
    got = anycast_peers(leaf, vpls, name)
    return None if got == want else "peers of %s: %s, not %s" % (name, got, want)


def test_anycast_peers_over_the_vxlan_device():
    """The peers of an anycast set go with the VXLAN device and are shown again
    once it is back."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    peer = [LEAF_LO["leaf2"]]
    expect(check_anycast_peers, leaf1, "web", "gw", peer)
    leaf1.cmd_raises("ip link set vxlan0 down")
    expect(check_anycast_peers, leaf1, "web", "gw", [])
    leaf1.cmd_raises("ip link set vxlan0 up")
    expect(check_anycast_peers, leaf1, "web", "gw", peer)


def test_advertise_routes():
    """advertise/routes mac replaces the MAC/IP routes of a set by one
    MAC-only route, none withdraws everything of the set."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    set_leaf(leaf1, "web", "irb/unique/advertise/routes", "mac")
    expect(check_route, spine, leaf1, 100, UNIQUE_MAC["leaf1"], None, True, STATIC)
    expect(
        check_route, spine, leaf1, 100, UNIQUE_MAC["leaf1"], UNIQUE_IP["leaf1"], False
    )
    set_leaf(leaf1, "web", "irb/unique/advertise/routes", "none")
    expect(check_route, spine, leaf1, 100, UNIQUE_MAC["leaf1"], None, False)
    expect(check_set_state, leaf1, "web", "disabled")
    edit_ok(leaf1, "remove", VPLS.format("web") + "/irb/unique/advertise")
    expect(
        check_route, spine, leaf1, 100, UNIQUE_MAC["leaf1"], UNIQUE_IP["leaf1"], True
    )


def test_external_vrrp():
    """redundancy-mode external-vrrp: a node without the addresses is a backup, not a
    misconfiguration."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    set_leaf(leaf1, "web", "irb/anycast[name=gw]/redundancy-mode", "external-vrrp")
    leaf1.cmd_raises("ip addr del %s/32 dev gw100" % VIP)
    expect(check_route, spine, leaf1, 100, VMAC4, VIP, False)
    expect(check_set_state, leaf1, "web", "standby", "anycast", "gw")
    leaf1.cmd_raises("ip addr add %s/32 dev gw100" % VIP)
    expect(check_route, spine, leaf1, 100, VMAC4, VIP, True)
    edit_ok(
        leaf1,
        "remove",
        VPLS.format("web") + "/irb/anycast[name='gw']/redundancy-mode",
    )


def test_mac_ip_advertise_disable():
    "evpn/mac-ip/advertise disable withdraws every IRB route of the domain."
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    adv = VPLS.format("web") + "/domain[name='dc']/evpn/mac-ip/advertise"
    set_leaf(leaf1, "web", "domain[name=dc]/evpn/mac-ip/advertise", "disable")
    expect(check_route, spine, leaf1, 100, VMAC4, VIP, False)
    expect(
        check_route, spine, leaf1, 100, UNIQUE_MAC["leaf1"], UNIQUE_IP["leaf1"], False
    )
    edit_ok(leaf1, "remove", adv)
    expect(check_route, spine, leaf1, 100, VMAC4, VIP, True)


def test_missing_device_warning():
    """A second anycast set whose MAC no device carries shows no-device at
    once and is logged after the hold time, once. A set with nothing
    configured is never reported."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    edits_ok(
        leaf1,
        vrf_edits(
            "merge",
            {
                "frr-vrf:vrf": [{"name": "T10", "type": "tenant"}],
                MODULE: {
                    "vpls": [
                        {
                            "name": "web",
                            "vrf": "T10",
                            "irb": {
                                "anycast": [
                                    {
                                        "name": "gw2",
                                        "auto-mac-id": 2,
                                        "ipv4": ["10.0.100.2"],
                                    }
                                ]
                            },
                        }
                    ]
                },
            },
        ),
    )
    expect(
        check_set_state,
        leaf1,
        "web",
        "no-device",
        "anycast",
        "gw2",
        detail="00:00:5e:00:01:02",
    )
    log = os.path.join(leaf1.gearlogdir, "zebra.log")

    def logged():
        try:
            with open(log) as f:
                n = f.read().count("anycast gw2 is not advertised for 60 s")
        except FileNotFoundError:
            n = 0
        return None if n == 1 else "logged %d times" % n

    expect(logged, count=90)

    # no false alarm: the anycast-only bridge domain has no unique set
    with open(log) as f:
        assert "vpls app unique is not advertised" not in f.read()
    edit_ok(leaf1, "remove", VPLS.format("web") + "/irb/anycast[name='gw2']")


def test_bridge_domain_delete():
    "Deleting a bridge domain withdraws its IRB routes."
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    rd = vni_rd(leaf1, 100)
    edit_ok(leaf1, "remove", VPLS.format("web"))
    expect(check_route, spine, leaf1, 100, VMAC4, VIP, False, rd=rd)
    expect(
        check_route,
        spine,
        leaf1,
        100,
        UNIQUE_MAC["leaf1"],
        UNIQUE_IP["leaf1"],
        False,
        rd=rd,
    )


def test_legacy_knobs_gone():
    "advertise-default-gw and advertise-svi-ip no longer exist."
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    for knob in ("advertise-default-gw", "advertise-svi-ip"):
        out = leaf1.vtysh_cmd(
            "conf t\nrouter bgp 65000\naddress-family l2vpn evpn\n%s" % knob,
            may_be_unknown=True,
        )
        assert "Unknown command" in out, out


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
