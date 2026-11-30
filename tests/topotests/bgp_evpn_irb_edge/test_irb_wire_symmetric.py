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
- A host's routes are dynamic: no static flag, no MAC Mobility community
  while the sequence number is 0, and after a move the new leaf advertises
  sequence number + 1 (RFC 7432 15).
- With an anycast Router's MAC (a macvlan on vlan4000, ANY_RMAC) and
  advertise-pip on (the default), the routes of the leaf itself carry the
  system MAC (the SVI's): the unique set and the IP Prefix routes. The
  anycast sets and the hosts carry the anycast MAC. advertise-pip off puts
  the anycast MAC on every route.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_edge_common import (
    HOSTS,
    LEAF_LO,
    VLL,
    access_port,
    add_macvlan,
    add_svi,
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
    LEAVES,
    LL200,
    VNIS,
    apply,
    check_rd,
    check_session,
    check_wire,
    dataplane,
    expected,
    macip_want,
    rd_of,
    setup_wire,
    start_exabgp,
    teardown_wire,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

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
    "vrr": False,
    "pip": True,
    # {host: (leaf, vni, mac, [ip], seq, router)} of the hosts a leaf has
    # learnt, router when the host is an IPv6 router (its NAs carry R)
    "hosts": {},
}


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
    for rd in state["gone"].get(leaf, {}).values():
        want = {k: v for k, v in want.items() if k[1] != wire.rd_key(rd)}
    rds = {vni: rd_of(leaf, vni) for vni in VNIS}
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
                    router=router and ":" in ip,
                    l3=l3("host", ip),
                )
            )
    if not state["l3vni"]:
        return want
    vrf_rd = rd_of(leaf, L3VNI)
    for prefix in state["rt5"]:
        nlri = wire.type5_nlri(vrf_rd, prefix, L3VNI)
        more = [wire.router_mac_ec(rmac_of(leaf, "prefix"))]
        # only the IP-VRF's Route Target, not a MAC-VRF's
        communities = sorted(
            [wire.rt_ec(ASN, L3VNI), wire.encap_ec(wire.TUNNEL_VXLAN)] + more
        )
        net = wire.evpn_nlri(nlri)[0]["prefix"]
        # a network statement takes the connected route's metric as MED
        want[(wire.PREFIX, wire.rd_key(vrf_rd), 0, net)] = (nlri, communities, None, 0)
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
    IPv6 MAC/IP routes carry the ARP/ND community with only the router
    flag besides them, disable leaves the routes as unset."""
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
    attributes, its link-local route does not. h1 sits in bd100 (mode 2)
    behind leaf1 and is a plain host: no ARP/ND community. h2 sits in
    bd200 (mode 1) behind leaf2 and is an IPv6 router (forwarding, the
    topotest default): its IPv6 routes carry the ARP/ND community with the
    router flag of its NAs (RFC 9047 3.1), its IPv4 route none."""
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


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
