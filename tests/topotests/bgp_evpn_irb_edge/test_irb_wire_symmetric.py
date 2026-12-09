#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Symmetric IRB and IP Prefix routes as the leaves put them on the wire,
octet by octet against the RFCs.

The layout and the receiver are those of test_irb_wire.py (ExaBGP 6 at
10.20.1.9 in the spine's namespace, an iBGP neighbor of both leaves, the
standard IRB sets of bd100 and bd200, dual stack). Here t10 is an EVPN VRF
on both leaves: L3VNI 4000 on VLAN 4000 of vxlan0, its SVI vlan4000 with
the leaf's own MAC (the Router's MAC, SYS_MAC). ARP and ND suppression is
on, the hosts are put on the bridges only when the host tests start.

What a route must be, beyond test_irb_wire.py:
- A MAC/IP route with an IPv4 or a global IPv6 address carries the
  L3VNI as Label2, the IP-VRF's Route Target besides the MAC-VRF's, and
  one Router's MAC community (RFC 9135 5.1, 8.1). The NLRI is 40 or 52
  octets long then.
- A MAC/IP route of a link-local address and a MAC-only route carry none
  of them. The link-local rule is FRR's: such an address only means
  something on its segment (RFC 9135 7).
- With prefix-routes-only on the VRF's VNI no MAC/IP route carries them.
- The IP Prefix routes of "advertise ipv4|ipv6 unicast" (RFC 9136 3.1 and
  4.4.1, the interface-less model): the VRF's RD, ESI 0, Ethernet Tag 0,
  gateway IP 0, the L3VNI as label, the IP-VRF's Route Target, the BGP
  Encapsulation community and the Router's MAC community, no MAC
  Mobility, and the MULTI_EXIT_DISC 0 of the network statement of a
  connected route.
- Without the L3VNI there is no IP Prefix route: its label with VXLAN is
  the IP-VRF's VNI (RFC 9136 3.1, RFC 8365 5.1.3). A source that comes
  while the L3VNI is gone is advertised once it is back, with its label.
- A host's routes are dynamic: no static flag, no MAC Mobility community
  while the sequence number is 0, and after a move the new leaf advertises
  sequence number + 1 (RFC 7432 15).
- With an anycast Router's MAC (a macvlan on vlan4000, ANY_RMAC) and
  advertise-pip on (the default), the routes of the leaf itself carry the
  system MAC (the SVI's): the unique set and the IP Prefix routes. The
  anycast sets and the hosts carry the anycast MAC. advertise-pip off puts
  the anycast MAC on every route.
- Those routes with the system MAC carry the system IP as next hop, the
  router ID of the EVPN instance (FRR's advertise-pip), all others the
  VTEP address. A router ID change moves every RD the leaf derives from it
  and the system IP: the routes go out under the new RDs with the new
  next hop, recomputed from their sources, and none stays under an old
  RD.
"""

import ipaddress
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib.topogen import get_topogen
from lib.topolog import logger
from lib.mgmt_edit import edit_ok

from irb_edge_common import (
    HOSTS,
    LEAF_LO,
    VLL,
    access_port,
    add_macvlan,
    add_svi,
    addr,
    check_vteps,
    config,
    expect,
    host_mac,
    vip,
    vip6,
    vni_map,
)
from irb_wire_common import (
    ASN,
    LEAF_ADDR,
    LEAVES,
    LL200,
    VNIS,
    apply,
    arp_nd,
    check_rd,
    check_rd_is,
    check_session,
    check_wire,
    dataplane,
    expected,
    macip_routes,
    macip_want,
    peer,
    rd_of,
    setup_wire,
    start_exabgp,
    teardown_wire,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

L3VNI = 4000
# the MAC of vlan4000, the system MAC
SYS_MAC = {"leaf1": "02:be:ef:00:01:a0", "leaf2": "02:be:ef:00:02:a0"}
# the anycast Router's MAC, a macvlan on vlan4000 of both leaves
ANY_RMAC = "02:00:00:00:0f:a0"
PREFIXES = ("10.0.100.0/24", "10.0.200.0/24", "2001:db8:100::/64", "2001:db8:200::/64")
HOST_IP6 = {"h1": "2001:db8:100::10", "h2": "2001:db8:200::20"}
# the gateway link-local a host speaks to, per VNI
GW_LL = {100: VLL, 200: LL200}

# what the leaves are configured to, as the tests go
state = {
    "prefix_only": False,
    # t10 has its L3VNI
    "l3vni": True,
    # {leaf: {vni: RD}} of the L2VNIs bgpd keeps configured while their
    # kernel mapping is gone: the leaf sends none of their routes
    "gone": {},
    "rt5": (),
    # {leaf: prefixes} of the IP Prefix routes of advertise-subnet, from
    # zebra and in no BGP table of t10
    "subnets": {},
    # {leaf: prefixes} of t10's default routes (default-originate)
    "defaults": {},
    "vrr": False,
    "pip": True,
    # {leaf: address} of the system IPs that differ from the VTEP address
    "sysip": {},
    # {host: (leaf, vni, mac, [ip], seq, router)} of the hosts a leaf has
    # learnt, router when the host is an IPv6 router (its NAs carry R)
    "hosts": {},
}


# its run-time configuration is classic BGP text
CLASSIC_BGPD = True


def route_map_permit(leaf, name, set_action=()):
    "Make route-map name on leaf: entry 10 permits, with set_action."
    entry = {"sequence": 10, "action": "permit"}
    if set_action:
        entry["set-action"] = list(set_action)
    edit_ok(
        leaf,
        "merge",
        "/frr-route-map:lib",
        {"frr-route-map:lib": {"route-map": [{"name": name, "entry": [entry]}]}},
    )


def route_map_delete(leaf, name):
    edit_ok(leaf, "delete", "/frr-route-map:lib/route-map[name='%s']" % name)


def dataplane_symmetric(leaf):
    dataplane(leaf)
    vni_map(leaf, L3VNI)
    leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % L3VNI)
    add_svi(leaf, L3VNI, SYS_MAC[leaf.name])
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")


def setup_module(mod):
    setup_wire(mod, dataplane_symmetric)


def teardown_module(_mod):
    teardown_wire()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# what a leaf must send
#


def rmac_of(leaf, kind):
    """The Router's MAC of a route of kind (unique, anycast, host or
    prefix) of leaf."""
    if not state["vrr"]:
        return SYS_MAC[leaf]
    if state["pip"] and kind in ("unique", "prefix"):
        return SYS_MAC[leaf]
    return ANY_RMAC


def nh_of(leaf, kind):
    """The next hop of a route of kind of leaf: the system IP (the router
    ID) on the routes that carry the system MAC, the VTEP on all others."""
    if state["vrr"] and state["pip"] and kind in ("unique", "prefix"):
        return state["sysip"].get(leaf, LEAF_LO[leaf])
    return LEAF_LO[leaf]


def l3_of(leaf):
    """l3(kind, ip) of expected(): the L3 attributes of a MAC/IP route
    with ip, None for a MAC-only route, a link-local, with
    prefix-routes-only and without the L3VNI."""

    def l3(kind, ip):
        if not state["l3vni"] or state["prefix_only"]:
            return None
        if not ip or ip.startswith("fe80:"):
            return None
        return (L3VNI, rmac_of(leaf, kind))

    return l3


def want_of(leaf, router_flag=None, unique=None, anycast=None):
    """Everything leaf must send in the current state: the IRB routes, the
    IMET routes, its hosts' routes and the IP Prefix routes."""
    l3 = l3_of(leaf)
    want = expected(leaf, router_flag, unique, anycast, l3=l3)
    rds = {vni: rd_of(leaf, vni) for vni in VNIS}
    for vni, mac, ip, kind in macip_routes(leaf, router_flag, unique, anycast):
        key = (wire.MACIP, wire.rd_key(rds[vni]), 0, mac, ip)
        nlri, ecs, pmsi = want[key]
        want[key] = (nlri, ecs, pmsi, None, nh_of(leaf, kind))
    for rd in state["gone"].get(leaf, {}).values():
        want = {k: v for k, v in want.items() if k[1] != wire.rd_key(rd)}
    for hleaf, vni, mac, ips, seq, router in state["hosts"].values():
        if hleaf != leaf:
            continue
        want.update(macip_want(rds[vni], vni, mac, None, static=False, seq=seq))
        for ip in ips:
            want.update(
                macip_want(
                    rds[vni],
                    vni,
                    mac,
                    ip,
                    static=False,
                    seq=seq,
                    nd=arp_nd(ip, "host", router=router),
                    l3=l3("host", ip),
                )
            )
    if not state["l3vni"]:
        return want
    vrf_rd = rd_of(leaf, L3VNI)
    # a network statement takes the connected route's metric as MED, a
    # subnet of advertise-subnet has none. A prefix from both sources is
    # one route, the network statement's: the test that has both prefers
    # it by its local preference.
    rt5 = [(p, None) for p in state["subnets"].get(leaf, ())]
    rt5 += [(p, 0) for p in state["rt5"]]
    rt5 += [(p, None) for p in state["defaults"].get(leaf, ())]
    for prefix, med in rt5:
        nlri = wire.type5_nlri(vrf_rd, prefix, L3VNI)
        more = [wire.router_mac_ec(rmac_of(leaf, "prefix"))]
        # only the IP-VRF's Route Target, not a MAC-VRF's
        communities = sorted(
            [wire.rt_ec(ASN, L3VNI), wire.encap_ec(wire.TUNNEL_VXLAN)] + more
        )
        net = wire.evpn_nlri(nlri)[0]["prefix"]
        want[(wire.PREFIX, wire.rd_key(vrf_rd), 0, net)] = (
            nlri,
            communities,
            None,
            med,
            nh_of(leaf, "prefix"),
        )
    return want


def check_state(router_flag=None, unique=None, anycast=None):
    "Both leaves send exactly what the current state asks for."
    for leaf in LEAVES:
        want = want_of(leaf, router_flag, unique, anycast)
        expect(check_wire, leaf, want, count=60)
        logger.info(
            "%s sends, as expected: %s",
            leaf,
            ", ".join(str(k[3:]) for k in sorted(want, key=str)),
        )


#
# configuration and hosts
#


def bgp_vrf(*lines):
    "Lines below router bgp of VRF t10 on both leaves."
    tgen = get_topogen()
    for leaf in LEAVES:
        config(
            tgen.gears[leaf],
            "\n".join(
                ["configure terminal", "router bgp %d vrf t10" % ASN] + list(lines)
            ),
        )


def vrf_vni(leaf, prefix_only):
    config(
        get_topogen().gears[leaf],
        "\n".join(
            [
                "configure terminal",
                "vrf t10",
                " vni %d%s" % (L3VNI, " prefix-routes-only" if prefix_only else ""),
                "exit-vrf",
            ]
        ),
    )


def evpn_af(leaf, *lines):
    "Lines below address-family l2vpn evpn of leaf's bgpd."
    head = ["configure terminal", "router bgp %d" % ASN, "address-family l2vpn evpn"]
    config(get_topogen().gears[leaf], "\n".join(head + list(lines)) + "\n")


def check_l3vni(leaf, prefix_only=False, rmac=None):
    """bgpd has L3VNI 4000 as the kernel's, with both L2VNIs linked, the
    VNI filter and the Router's MAC as configured."""
    out = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show bgp l2vpn evpn vni %d json" % L3VNI, isjson=True)
    )
    want = {
        "inKernel": "True",
        "vniFilter": "prefix-routes-only" if prefix_only else "none",
        "rmac": rmac or SYS_MAC[leaf],
        "sysMac": SYS_MAC[leaf],
    }
    got = {k: out.get(k) for k in want}
    if got != want or sorted(out.get("l2Vnis", [])) != list(VNIS):
        return "%s L3VNI %d: %s" % (leaf, L3VNI, out)
    return None


def host_addrs(host):
    "The addresses a host speaks from: IPv4, global IPv6, link-local."
    lls = host.cmd_raises("ip -6 -o addr show dev %s-eth0 scope link" % host.name)
    ll = lls.split()[3].split("/")[0]
    return [HOSTS[host.name]["ip"], HOST_IP6[host.name], ll]


def speak(host, vni):
    """host resolves its gateway's addresses anew and pings each from the
    matching source, so its leaf learns all its addresses now (a kernel
    neighbor unused for 60 s may be gone)."""
    host.cmd_raises("ip neigh flush dev %s-eth0" % host.name)
    for target in (vip(vni), vip6(vni)):
        expect(_ping, host, target)
    expect(_ping, host, "%s%%%s-eth0" % (GW_LL[vni], host.name))


def _ping(host, target):
    cmd = "ping -6" if ":" in target else "ping"
    out = host.run("%s -c 1 -W 1 %s" % (cmd, target))
    return None if " 0% packet loss" in out else out


def check_learnt(leaf, vni, mac, ips):
    "zebra has mac and every address of ips as local entries of vni."
    out = leaf.vtysh_cmd("show evpn arp-cache vni %d json" % vni, isjson=True)
    for ip in ips:
        n = out.get(ip)
        if not n or n.get("type") != "local" or n.get("mac") != mac:
            return "%s vni %d %s: %s" % (leaf.name, vni, ip, n)
    return None


def host_on(host, leaf, vni):
    """host speaks behind leaf in vni, and the state expects its routes,
    MAC-only and one per address."""
    speak(host, vni)
    mac = host_mac(host)
    ips = host_addrs(host)
    expect(check_learnt, leaf, vni, mac, ips)
    return mac, ips


#
# tests
#


def test_evpn_convergence():
    """Both leaves see each other as remote VTEP, have t10 as EVPN VRF with
    L3VNI 4000, take the configuration and have ExaBGP as an established
    neighbor. Every RD is type 1 with the router ID."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for leaf in LEAVES:
        vrf_vni(leaf, False)
    bgp_vrf(" address-family l2vpn evpn", " exit-address-family")
    apply()
    start_exabgp()
    for leaf in LEAVES:
        expect(check_l3vni, leaf, count=60)
        r = check_rd(leaf)
        assert r is None, r


def test_ip_vrf_rd():
    """The IP-VRF's RD is type 1 with the leaf's own address, the router ID
    its MAC-VRFs' RDs use, and a number unique on the leaf (RFC 7432 7.9,
    RFC 9136 3.1). t10's own router ID is the anycast address 10.0.200.1
    here, the same on both leaves: an RD from it would be the same on
    both, and a route reflector would keep one leaf's IP Prefix route of
    a shared subnet only."""
    tgen = _tgen()
    for leaf in LEAVES:
        out = tgen.gears[leaf].vtysh_cmd("show bgp vrf t10 json", isjson=True)
        assert out.get("routerId") == vip(200), out
    for leaf in LEAVES:
        r = check_rd(leaf, VNIS + (L3VNI,))
        assert r is None, r


def test_irb_routes():
    """advertise-router-flag unset: the IRB routes of IPv4 and global IPv6
    addresses carry Label2, the IP-VRF's Route Target and the Router's MAC,
    the link-locals and the IMET routes none of them."""
    _tgen()
    apply()
    check_state()


def test_irb_routes_router_flag():
    """advertise-router-flag enable together with the L3 attributes: the
    ARP/ND community of the IPv6 MAC/IP routes has R set besides them,
    disable leaves the routes as unset."""
    _tgen()
    apply("enable")
    check_state("enable")
    apply("disable")
    check_state("disable")
    apply()
    check_state()


def test_irb_mac_only():
    """advertise routes mac on every set: the MAC-only routes carry no
    Label2 and no L3 attributes, and come back with them as MAC/IP
    routes."""
    _tgen()
    apply(unique="mac", anycast="mac")
    check_state(unique="mac", anycast="mac")
    apply()
    check_state()


def test_prefix_routes():
    """advertise ipv4 unicast and ipv6 unicast with a network per subnet:
    one IP Prefix route per network as RFC 9136 3.1 and 4.4.1 say, the
    MAC/IP routes as before. Removing the IPv6 one withdraws the IPv6
    prefixes only, adding it again brings them back."""
    _tgen()
    v4 = [p for p in PREFIXES if ":" not in p]
    v6 = [p for p in PREFIXES if ":" in p]
    bgp_vrf(
        " address-family ipv4 unicast",
        *["  network %s" % p for p in v4],
        " exit-address-family",
        " address-family ipv6 unicast",
        *["  network %s" % p for p in v6],
        " exit-address-family",
        " address-family l2vpn evpn",
        "  advertise ipv4 unicast",
        "  advertise ipv6 unicast",
    )
    state["rt5"] = PREFIXES
    check_state()
    bgp_vrf(" address-family l2vpn evpn", "  no advertise ipv6 unicast")
    state["rt5"] = tuple(v4)
    check_state()
    bgp_vrf(" address-family l2vpn evpn", "  advertise ipv6 unicast")
    state["rt5"] = PREFIXES
    check_state()


def test_prefix_routes_only():
    """prefix-routes-only on the VRF's VNI of a running L3VNI: no MAC/IP
    route carries Label2 or the L3 attributes any more, the IP Prefix
    routes stay, and bgpd shows the filter. Taking it off brings the L3
    attributes back."""
    _tgen()
    for leaf in LEAVES:
        vrf_vni(leaf, True)
    state["prefix_only"] = True
    check_state()
    for leaf in LEAVES:
        assert check_l3vni(leaf, prefix_only=True) is None
    for leaf in LEAVES:
        vrf_vni(leaf, False)
    state["prefix_only"] = False
    check_state()
    for leaf in LEAVES:
        assert check_l3vni(leaf) is None


def test_l3vni_changes_keep_a_gone_l2vni_gone():
    """VNI 200 of leaf1 stays configured in bgpd (vni 200, no RD) while its
    kernel mapping goes: leaf1 withdraws every route of VNI 200, the IMET
    route included, so no peer floods VNI 200 to leaf1 any more. Changes
    of t10's L3VNI touch the MAC/IP routes of the live VNI 100 and leave
    VNI 200's routes withdrawn: prefix-routes-only on and off, and the
    L3VNI's kernel mapping removed (zebra deletes the L3VNI in bgpd) and
    added again. The mapping back brings VNI 200's routes back, the
    configuration goes last."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    evpn_af("leaf1", "vni 200", "exit-vni")
    rd = rd_of("leaf1", 200)
    vni_map(leaf1, 200, add=False)
    state["gone"] = {"leaf1": {200: rd}}
    check_state()

    for prefix_only in (True, False):
        for leaf in LEAVES:
            vrf_vni(leaf, prefix_only)
        state["prefix_only"] = prefix_only
        check_state()
        for leaf in LEAVES:
            expect(check_l3vni, leaf, prefix_only=prefix_only)

    for leaf in LEAVES:
        vni_map(tgen.gears[leaf], L3VNI, add=False)
    state["l3vni"] = False
    check_state()
    for leaf in LEAVES:
        vni_map(tgen.gears[leaf], L3VNI)
    state["l3vni"] = True
    for leaf in LEAVES:
        expect(check_l3vni, leaf, count=60)
    check_state()

    vni_map(leaf1, 200)
    state["gone"] = {}
    check_state()
    evpn_af("leaf1", "no vni 200")
    check_state()


def test_host_routes():
    """A learnt host is advertised dynamic: a MAC-only route and one MAC/IP
    route per address, no static flag, no MAC Mobility community at
    sequence number 0. Its IPv4 and global IPv6 routes carry the L3
    attributes, its link-local route does not. Its IPv6 routes carry the
    ARP/ND community with the router flag of its NAs and O (RFC 9047 3.1),
    its IPv4 route none. h1 sits in bd100 (mode 2) behind leaf1 and is a
    plain host, h2 sits in bd200 (mode 1) behind leaf2 and is an IPv6
    router (forwarding, the topotest default)."""
    tgen = _tgen()
    tgen.gears["h1"].cmd_raises("sysctl -w net.ipv6.conf.all.forwarding=0")
    for host in ("h1", "h2"):
        h = tgen.gears[host]
        h.cmd_raises("ip -6 addr add %s/64 dev %s-eth0 nodad" % (HOST_IP6[host], host))
    for host in ("h1", "h2"):
        hleaf, vni = HOSTS[host]["leaf"], HOSTS[host]["vni"]
        access_port(tgen.gears[hleaf], "%s-eth1" % hleaf, vni)
    for host in ("h1", "h2"):
        hleaf, vni = HOSTS[host]["leaf"], HOSTS[host]["vni"]
        mac, ips = host_on(tgen.gears[host], tgen.gears[hleaf], vni)
        state["hosts"][host] = (hleaf, vni, mac, ips, 0, host == "h2")
    check_state()


def test_host_move():
    """h1's MAC and addresses move to leaf2 (h2 takes them over in bd100,
    h1 goes down): leaf2 advertises every route of the MAC with MAC
    Mobility sequence number 1 and no static flag, leaf1 withdraws its
    own (RFC 7432 15). The move back gives sequence number 2 on leaf1 and
    leaf2 withdraws."""
    tgen = _tgen()
    h1, h2 = tgen.gears["h1"], tgen.gears["h2"]
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    _, _, mac1, ips1, _, _ = state["hosts"]["h1"]
    ips2 = state["hosts"]["h2"][3]

    # h2 leaves bd200: leaf2 forgets it as a host does whose entries age
    h2.cmd_raises("ip link set h2-eth0 down")
    leaf2.cmd_raises("bridge vlan del vid 200 dev leaf2-eth1")
    for ip in ips2:
        leaf2.cmd_raises("ip neigh flush to %s dev vlan200" % ip)
    del state["hosts"]["h2"]
    check_state()

    # h1 goes silent behind leaf1, h2 comes up with its MAC and addresses,
    # a plain host as h1
    h1.cmd_raises("ip link set h1-eth0 down")
    h2.cmd_raises("sysctl -w net.ipv6.conf.all.forwarding=0")
    h2.cmd_raises("ip addr flush dev h2-eth0")
    h2.cmd_raises("ip link set h2-eth0 addrgenmode none")
    h2.cmd_raises("ip link set h2-eth0 address %s" % mac1)
    h2.cmd_raises("ip addr add %s/24 dev h2-eth0" % ips1[0])
    for ip in ips1[1:]:
        h2.cmd_raises("ip -6 addr add %s/64 dev h2-eth0 nodad" % ip)
    leaf2.cmd_raises("bridge vlan add vid 100 dev leaf2-eth1 pvid untagged")
    h2.cmd_raises("ip link set h2-eth0 up")
    speak(h2, 100)
    expect(check_learnt, leaf2, 100, mac1, ips1)
    state["hosts"]["h1"] = ("leaf2", 100, mac1, ips1, 1, False)
    check_state()

    # and back: h2 goes down, h1 speaks again
    h2.cmd_raises("ip link set h2-eth0 down")
    h1.cmd_raises("ip link set h1-eth0 up")
    speak(h1, 100)
    expect(check_learnt, leaf1, 100, mac1, ips1)
    state["hosts"]["h1"] = ("leaf1", 100, mac1, ips1, 2, False)
    check_state()


def test_anycast_router_mac():
    """An anycast Router's MAC on vlan4000: with advertise-pip on the
    unique set and the IP Prefix routes carry the system MAC, the anycast
    sets and the host the anycast MAC. advertise-pip off puts the anycast
    MAC on every route, on again restores the split, and without the
    macvlan every route carries the system MAC again."""
    tgen = _tgen()
    speak(tgen.gears["h1"], 100)
    for leaf in LEAVES:
        add_macvlan(tgen.gears[leaf], "vrr4000", "vlan%d" % L3VNI, ANY_RMAC)
    for leaf in LEAVES:
        expect(check_l3vni, leaf, rmac=ANY_RMAC)
    state["vrr"] = True
    check_state()

    bgp_vrf(" address-family l2vpn evpn", "  no advertise-pip")
    state["pip"] = False
    check_state()
    bgp_vrf(" address-family l2vpn evpn", "  advertise-pip")
    state["pip"] = True
    check_state()

    for leaf in LEAVES:
        tgen.gears[leaf].cmd_raises("ip link del vrr4000")
    for leaf in LEAVES:
        expect(check_l3vni, leaf)
    state["vrr"] = False
    speak(tgen.gears["h1"], 100)
    check_state()


NEW_RID = "10.10.10.11"


def test_router_id_change():
    """leaf1's router ID changes to 10.10.10.11: the RDs of its MAC-VRFs
    and of its IP-VRF take it (RFC 7432 7.9, RFC 9136 3.1), and leaf1
    sends exactly its routes, the IP Prefix and host routes included,
    under the new RDs. The old router ID back brings the old RDs back.
    advertise-pip is off for the test: with it on the system IP of an
    IPv4 VTEP is the router ID, and 10.10.10.11 is no VTEP."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    bgp_vrf(" address-family l2vpn evpn", "  no advertise-pip")
    state["pip"] = False
    for rid in (NEW_RID, LEAF_LO["leaf1"]):
        config(
            leaf1, "configure terminal\nrouter bgp %d\n bgp router-id %s\n" % (ASN, rid)
        )
        expect(check_session, "leaf1", count=60)
        for host, learnt in state["hosts"].items():
            speak(tgen.gears[host], learnt[1])
        check_state()
        expect(check_rd, "leaf1", VNIS + (L3VNI,), rid)
    bgp_vrf(" address-family l2vpn evpn", "  advertise-pip")
    state["pip"] = True
    check_state()


#
# a router ID change with advertise-pip: the system IP is the router ID
#


def anycast_rmac(on):
    """The anycast Router's MAC on vlan4000 of both leaves, or none: with
    advertise-pip on, the routes of the leaf itself then carry the system
    MAC and the system IP."""
    tgen = get_topogen()
    for leaf in LEAVES:
        if on:
            add_macvlan(tgen.gears[leaf], "vrr4000", "vlan%d" % L3VNI, ANY_RMAC)
        else:
            tgen.gears[leaf].cmd_raises("ip link del vrr4000")
    for leaf in LEAVES:
        expect(check_l3vni, leaf, rmac=ANY_RMAC if on else None)
    state["vrr"] = on


def new_rid_reachable():
    """10.10.10.11 is an address of leaf1 that leaf2 and the spine reach, so
    a system IP of it is a usable next hop."""
    tgen = get_topogen()
    tgen.gears["leaf1"].cmd_raises("ip addr replace %s/32 dev lo" % NEW_RID)
    for node in ("leaf2", "spine"):
        tgen.gears[node].cmd_raises("ip route replace %s/32 via 10.20.1.1" % NEW_RID)


def networks(add, remove):
    """Network statements of t10 on both leaves for the prefixes of add,
    none for those of remove, and both families advertised in EVPN."""
    lines = []
    for afi, v6 in (("ipv4", False), ("ipv6", True)):
        lines += [" address-family %s unicast" % afi]
        lines += ["  network %s" % p for p in add if (":" in p) == v6]
        lines += ["  no network %s" % p for p in remove if (":" in p) == v6]
        lines += [" exit-address-family"]
    lines += [
        " address-family l2vpn evpn",
        "  advertise ipv4 unicast",
        "  advertise ipv6 unicast",
    ]
    bgp_vrf(*lines)


def change_rid(rid):
    """leaf1's router ID becomes rid, which is its system IP: the session
    comes back, the hosts speak again."""
    tgen = get_topogen()
    config(
        tgen.gears["leaf1"],
        "configure terminal\nrouter bgp %d\n bgp router-id %s\n" % (ASN, rid),
    )
    state["sysip"]["leaf1"] = rid
    expect(check_session, "leaf1", count=60)
    hosts_speak()


def hosts_speak():
    "The learnt hosts speak again, so their leaves have them now."
    for host, learnt in state["hosts"].items():
        speak(get_topogen().gears[host], learnt[1])


def check_sysip(leaf, rid):
    "bgpd took rid as leaf's system IP."
    out = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show bgp l2vpn evpn vni %d json" % L3VNI, isjson=True)
    )
    if out.get("sysIP") != rid:
        return "%s: system IP %s, expected %s" % (leaf, out.get("sysIP"), rid)
    return None


def test_router_id_change_with_pip_auto_rd():
    """advertise-pip on with an anycast Router's MAC: leaf1's own IRB routes
    (the unique set of VNI 100) carry its system IP, the router ID, as next
    hop. After a router ID change to 10.10.10.11, reachable from the other
    nodes, they go out under the new RD with 10.10.10.11 as next hop, and
    nothing stays under the old RD. The same back to 10.10.10.10. No IP
    Prefix route is sent, the next test has them."""
    _tgen()
    new_rid_reachable()
    networks([], state["rt5"])
    state["rt5"] = ()
    anycast_rmac(True)
    hosts_speak()
    check_state()
    for rid in (NEW_RID, LEAF_LO["leaf1"]):
        change_rid(rid)
        expect(check_sysip, "leaf1", rid)
        check_state()
        expect(check_rd, "leaf1", VNIS + (L3VNI,), rid)
    anycast_rmac(False)
    check_state()


def test_router_id_change_with_pip_configured_rd():
    """The same with a configured RD on VNI 100 of leaf1: the RD stays
    65000:100 before and after each change, the unique set's routes take
    the new system IP as next hop."""
    _tgen()
    new_rid_reachable()
    networks([], state["rt5"])
    state["rt5"] = ()
    evpn_af("leaf1", "vni 100", " rd 65000:100", "exit-vni")
    expect(check_rd_is, "leaf1", 100, "65000:100")
    anycast_rmac(True)
    hosts_speak()
    check_state()
    for rid in (NEW_RID, LEAF_LO["leaf1"]):
        change_rid(rid)
        expect(check_sysip, "leaf1", rid)
        expect(check_rd_is, "leaf1", 100, "65000:100")
        check_state()
        expect(check_rd, "leaf1", (200, L3VNI), rid)
    anycast_rmac(False)
    evpn_af("leaf1", "no vni 100")
    check_state()


def test_router_id_change_with_pip_prefixes():
    """advertise-pip on with an anycast Router's MAC, two kinds of IP Prefix
    routes on leaf1: the subnets of VNI 200 from network statements of t10
    (in t10's BGP table) and those of VNI 100 from advertise-subnet (from
    zebra, in no BGP table of t10). After a router ID change to
    10.10.10.11 both kinds go out under the new IP-VRF RD with the new
    system IP as next hop and none under the old RD. Removing both
    sources withdraws them under every RD. Then the old router ID."""
    _tgen()
    v100 = tuple(p for p in PREFIXES if ":100" in p or ".100." in p)
    v200 = tuple(p for p in PREFIXES if p not in v100)
    new_rid_reachable()
    networks(
        [p for p in v200 if p not in state["rt5"]],
        [p for p in state["rt5"] if p in v100],
    )
    state["rt5"] = v200
    evpn_af("leaf1", "vni 100", " advertise-subnet", "exit-vni")
    state["subnets"] = {"leaf1": v100}
    anycast_rmac(True)
    hosts_speak()
    check_state()

    change_rid(NEW_RID)
    expect(check_sysip, "leaf1", NEW_RID)
    check_state()
    expect(check_rd, "leaf1", VNIS + (L3VNI,), NEW_RID)

    networks([], v200)
    state["rt5"] = ()
    evpn_af("leaf1", "vni 100", " no advertise-subnet", "exit-vni")
    state["subnets"] = {}
    check_state()

    change_rid(LEAF_LO["leaf1"])
    check_state()
    anycast_rmac(False)
    evpn_af("leaf1", "no vni 100")
    check_state()


def test_router_id_change_with_one_prefix_from_two_sources():
    """The subnets of VNI 100 from both sources on leaf1: zebra's (advertise-
    subnet) and network statements of t10 with local preference 200, so the
    BGP path is the preferred one and comes first in the EVPN table. Each
    prefix is one route at the peer, the BGP path's (MED 0). After a router
    ID change to 10.10.10.11 it is under the new RD only. Removing zebra's
    source keeps it as the BGP path has it, removing the network statements
    then withdraws it under every RD. The old router ID back at the end. A
    withdrawal has to take the path of its own source: zebra's withdrawal
    of the prefix must not take the BGP path."""
    tgen = _tgen()
    v100 = tuple(p for p in PREFIXES if ":100" in p or ".100." in p)
    new_rid_reachable()
    networks([], state["rt5"])
    state["rt5"] = ()
    evpn_af("leaf1", "vni 100", " advertise-subnet", "exit-vni")
    state["subnets"] = {"leaf1": v100}
    check_state()

    for leaf in LEAVES:
        route_map_permit(
            tgen.gears[leaf],
            "LP200",
            [
                {
                    "action": "frr-bgp-route-map:set-local-preference",
                    "rmap-set-action": {"frr-bgp-route-map:local-pref": "200"},
                }
            ],
        )
    lines = []
    for afi, v6 in (("ipv4", False), ("ipv6", True)):
        lines += [" address-family %s unicast" % afi]
        lines += ["  network %s route-map LP200" % p for p in v100 if (":" in p) == v6]
        lines += [" exit-address-family"]
    bgp_vrf(*lines)
    state["rt5"] = v100
    check_state()

    change_rid(NEW_RID)
    check_state()
    expect(check_rd, "leaf1", VNIS + (L3VNI,), NEW_RID)

    evpn_af("leaf1", "vni 100", " no advertise-subnet", "exit-vni")
    state["subnets"] = {}
    check_state()
    networks([], v100)
    state["rt5"] = ()
    check_state()

    change_rid(LEAF_LO["leaf1"])
    check_state()
    for leaf in LEAVES:
        route_map_delete(tgen.gears[leaf], "LP200")
    evpn_af("leaf1", "no vni 100")
    check_state()


#
# IP Prefix routes and the L3VNI
#

# the key of an IP Prefix route in bgpd's JSON: [5]:[tag]:[length]:[address]
PREFIX_KEY = re.compile(r"\[5\]:\[\d+\]:\[(\d+)\]:\[([^\]]+)\]")
# the subnets leaf1 gets on vlan100 while t10 has no L3VNI, with the
# address that brings each
NEW_SUBNETS = {
    "10.0.101.0/24": "10.0.101.1/24",
    "2001:db8:101::/64": "2001:db8:101::1/64",
}


def prefix_routes(leaf):
    """{(RD, prefix)} of the IP Prefix routes in leaf's EVPN table, its own
    and those it received."""
    out = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show bgp l2vpn evpn route type prefix json", isjson=True)
    )
    found = set()
    for rd, table in out.items():
        if not isinstance(table, dict):
            continue
        for key in table:
            m = PREFIX_KEY.fullmatch(key)
            if m:
                net = ipaddress.ip_network("%s/%s" % (m.group(2), m.group(1)))
                found.add((rd, str(net)))
    return found


def check_zebra_prefix_seen(leaf, prefix):
    """bgpd of leaf logged zebra's add of prefix for t10 (debug bgp zebra),
    so it has handled it."""
    gear = get_topogen().gears[leaf]
    needle = "Recv prefix %s ADD on vrf t10" % prefix
    with open(os.path.join(gear.gearlogdir, "bgpd.log")) as f:
        if needle in f.read():
            return None
    return "%s: no '%s' in bgpd.log" % (leaf, needle)


def check_network_best(leaf, prefix):
    """t10's BGP table of leaf has a best path for prefix, so bgpd ran the
    best path selection of the network statement's path."""
    afi = "ipv6" if ":" in prefix else "ipv4"
    out = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show bgp vrf t10 %s unicast %s json" % (afi, prefix), isjson=True)
    )
    for path in out.get("paths", []):
        if path.get("bestpath", {}).get("overall") is True:
            return None
    return "%s: t10 has no best path for %s: %s" % (leaf, prefix, out)


def test_prefix_routes_wait_for_the_l3vni():
    """The label of an IP Prefix route with VXLAN is the IP-VRF's VNI (RFC
    9136 3.1, RFC 8365 5.1.3), there is none without the L3VNI. t10
    advertises its BGP routes through route-map RT5ALL (permit all), then
    its L3VNI mapping goes on both leaves, the L2VNIs and their SVIs stay.
    While it is gone, leaf1 gets a new subnet on vlan100 (zebra's source,
    advertise-subnet on VNI 100), and both leaves get network statements of
    VNI 200's subnets (t10's BGP table) and drop the route-map, which
    advertises t10's BGP routes again. Once bgpd has handled all of it, no
    EVPN table of the leaves holds an IP Prefix route and the peer got
    none since the withdrawals of the mapping's removal: no UPDATE of the
    interval announced one, so none came and went. The mapping back brings
    one IP Prefix route per prefix with the L3VNI 4000 as label."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    v100 = tuple(p for p in PREFIXES if ":100" in p or ".100." in p)
    v200 = tuple(p for p in PREFIXES if p not in v100)
    networks([], state["rt5"])
    state["rt5"] = ()
    for leaf in LEAVES:
        route_map_permit(tgen.gears[leaf], "RT5ALL")
    bgp_vrf(
        " address-family l2vpn evpn",
        "  advertise ipv4 unicast route-map RT5ALL",
        "  advertise ipv6 unicast route-map RT5ALL",
    )
    evpn_af("leaf1", "vni 100", " advertise-subnet", "exit-vni")
    state["subnets"] = {"leaf1": v100}
    hosts_speak()
    check_state()

    for leaf in LEAVES:
        vni_map(tgen.gears[leaf], L3VNI, add=False)
    state["l3vni"] = False
    hosts_speak()
    check_state()
    # the IP Prefix routes are withdrawn at the peer: what each leaf sends
    # from here on until the mapping is back
    marks = {leaf: peer["exabgp"].mark(LEAF_ADDR[leaf]) for leaf in LEAVES}

    for subnet_addr in NEW_SUBNETS.values():
        addr(leaf1, "vlan100", subnet_addr)
    lines = []
    for afi, v6 in (("ipv4", False), ("ipv6", True)):
        lines += [" address-family %s unicast" % afi]
        lines += ["  network %s" % p for p in v200 if (":" in p) == v6]
        lines += [" exit-address-family"]
    bgp_vrf(*lines)
    for leaf in LEAVES:
        for prefix in v200:
            expect(check_network_best, leaf, prefix)
    bgp_vrf(
        " address-family l2vpn evpn",
        "  no advertise ipv4 unicast route-map RT5ALL",
        "  no advertise ipv6 unicast route-map RT5ALL",
    )
    for prefix in NEW_SUBNETS:
        expect(check_zebra_prefix_seen, "leaf1", prefix)
    for leaf in LEAVES:
        found = prefix_routes(leaf)
        assert not found, "%s holds IP Prefix routes without the L3VNI: %s" % (
            leaf,
            sorted(found),
        )
    hosts_speak()
    check_state()
    for leaf in LEAVES:
        err = peer["exabgp"].check_no_announcement(
            LEAF_ADDR[leaf], marks[leaf], wire.PREFIX
        )
        assert err is None, "%s without the L3VNI: %s" % (leaf, err)

    for leaf in LEAVES:
        vni_map(tgen.gears[leaf], L3VNI)
    state["l3vni"] = True
    for leaf in LEAVES:
        expect(check_l3vni, leaf, count=60)
    state["subnets"] = {"leaf1": v100 + tuple(NEW_SUBNETS)}
    state["rt5"] = v200
    hosts_speak()
    check_state()

    networks([], v200)
    state["rt5"] = ()
    for leaf in LEAVES:
        route_map_delete(tgen.gears[leaf], "RT5ALL")
    for subnet_addr in NEW_SUBNETS.values():
        addr(leaf1, "vlan100", subnet_addr, add=False)
    evpn_af("leaf1", "vni 100", " no advertise-subnet", "exit-vni")
    evpn_af("leaf1", "no vni 100")
    state["subnets"] = {}
    check_state()


#
# default-originate in a VRF without a live L3VNI
#

DEFAULTS = ("0.0.0.0/0", "::/0")
# a prefix of t10 that leaf1 sends after a configuration step of t11: the
# UPDATEs that step made bgpd send are on the wire before it
MARKER = "10.0.100.0/24"


def default_originate(leaf, vrf, add):
    "default-originate ipv4 and ipv6 of vrf on leaf, on or off."
    lines = [
        "configure terminal",
        "router bgp %d vrf %s" % (ASN, vrf),
        " address-family l2vpn evpn",
    ]
    no = "" if add else "no "
    lines += ["  %sdefault-originate %s" % (no, afi) for afi in ("ipv4", "ipv6")]
    config(get_topogen().gears[leaf], "\n".join(lines))


def check_defaults_kept(leaf, since, rd):
    """leaf withdrew no default route of RD rd after the mark since, and
    announced them with the L3VNI as label only. The session lasted
    through the interval: a session end removes the routes without a
    withdrawal."""
    err = peer["exabgp"].check_session_kept(LEAF_ADDR[leaf], since)
    if err:
        return err
    keys = {
        wire.route_key(wire.evpn_nlri(wire.type5_nlri(rd, p, L3VNI))[0])
        for p in DEFAULTS
    }
    for u, _ in peer["exabgp"].updates(LEAF_ADDR[leaf], since):
        for r in u["withdraw"]:
            if wire.route_key(r) in keys:
                return "%s withdrew %s" % (leaf, wire.route_key(r))
        for r in u["announce"]:
            if wire.route_key(r) in keys and r["label1"] != L3VNI:
                return "%s announced %s with label %s" % (
                    leaf,
                    wire.route_key(r),
                    r["label1"],
                )
    return None


def check_marker(leaf, rd):
    "The peer has leaf's IP Prefix route of MARKER."
    key = wire.route_key(wire.evpn_nlri(wire.type5_nlri(rd, MARKER, L3VNI))[0])
    if key in peer["exabgp"].rib(LEAF_ADDR[leaf]):
        return None
    return "%s: no %s at the peer" % (leaf, key)


def test_default_routes_of_a_vrf_without_l3vni():
    """t10 of leaf1 originates the default routes. t11 is a VRF of leaf1
    with t10's RD and no L3VNI: default-originate in t11 originates
    nothing, and neither its enable nor its disable withdraws t10's
    default routes or changes their label. The peer's UPDATEs from before
    the enable on show no withdrawal and no other label, the default
    routes stay at the peer with label 4000."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    default_originate("leaf1", "t10", True)
    state["defaults"] = {"leaf1": DEFAULTS}
    check_state()

    rd = rd_of("leaf1", L3VNI)
    leaf1.cmd_raises("ip link add t11 type vrf table 11")
    leaf1.cmd_raises("ip link set t11 up")
    config(
        leaf1,
        "configure terminal\nrouter bgp %d vrf t11\n address-family l2vpn evpn\n"
        "  rd %s\n" % (ASN, rd),
    )
    since = peer["exabgp"].mark(LEAF_ADDR["leaf1"])
    for add in (True, False):
        default_originate("leaf1", "t11", add)
        networks([MARKER], [])
        expect(check_marker, "leaf1", rd, count=60)
        err = check_defaults_kept("leaf1", since, rd)
        assert err is None, "default-originate %s in t11: %s" % (
            "enable" if add else "disable",
            err,
        )
        state["rt5"] = (MARKER,)
        check_state()
        networks([], [MARKER])
        state["rt5"] = ()
        check_state()

    config(leaf1, "configure terminal\nno router bgp %d vrf t11\n" % ASN)
    leaf1.cmd_raises("ip link del t11")
    default_originate("leaf1", "t10", False)
    state["defaults"] = {}
    check_state()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
