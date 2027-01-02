# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Shared topology, dataplane and checks of the bgp_evpn_irb_mh modules.

The IRB advertisement of frr-services with an EVPN multihomed host. Two
leaves and a spine route reflector without VNIs on one segment s1. The
spine is the vantage point for what a leaf sends: a leaf's table also
holds the other leaf's routes for the same anycast MACs.

hm is dual-homed: hm-eth0 to leaf1-eth1 and hm-eth1 to leaf2-eth1 are
direct veth pairs, so a leaf taking its member down takes the host's
carrier with it. Each leaf bonds its member into hostbond1, which is the
all-active Ethernet segment ESI 03:44:38:39:ff:ff:01:00:00:01 in
VLAN 100. leaf1 has the higher DF preference and is the DF.

hm bonds its two members in active-backup mode with all_slaves_active, so
it receives on both members but sends only on the active one. That is what
makes the "reply hashed to the peer" cases deterministic: the test picks
the active member instead of guessing a LACP hash. Both leaves keep their
segment up whichever member is active.

Single-homed hosts: h1 on leaf1-eth2 and h3 on leaf2-eth4 in VLAN 200
(routed to hm by their leaf), h2 on leaf2-eth2 in VLAN 100 (bridged to
hm), hx on leaf2-eth3 in VLAN 100 (takes over hm's MAC and address in the
mobility cases).

Each leaf has VRF t10, a VLAN-aware bridge and one VXLAN device carrying
VNI 100 (VLAN 100) and VNI 200 (VLAN 200), with neigh_suppress on the
VXLAN port. IRB layouts, alike on both leaves and both VNIs:

- mode 1: the anycast set (shared MAC any_mac(vni), IPv4, IPv6 and the
  link-local fe80::1) on the SVI, no unique addresses,
  unsolicited-neighbor-learning enable.
- mode 2: unique-on-interface svi, the SVI carries the leaf's unique MAC
  and addresses, the anycast set lives on the macvlans gw<vni> (IPv4,
  00:00:5e:00:01:01) and gw<vni>v6 (IPv6 and fe80::1, 00:00:5e:00:02:01),
  unsolicited-neighbor-learning disable.
- mode 4: mode 1 plus the unique set on a macvlan u<vni> with the unique
  MAC and an IPv4 /32.

Every set with IPv6 names its link-local explicitly, so a change of the
link-local default does not change the routes the tests expect.

The leaves and the spine run bgpd --model: BGP and EVPN are the YANG
section of their frr.conf. The leaves declare the bridge domains bd100
and bd200 of the tenant T10 there, which puts the VNIs in EVPN, and the
tests change only their IRB.

The edge suite's helpers (frr-services JSON through the MD-CLI's edit, route,
set state, zebra and kernel lookups) are reused from
bgp_evpn_irb_edge/irb_edge_common.py.
"""

import json
import os
import re
import sys
import warnings

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))

# pylint: disable=C0413,W0611
from lib import bond, topotest
from lib.evpn import evpn_zebra_es
from lib.evpn_segment import (
    beside_segments,
    no_segment_ok,
    segment_ok,
    segment_path,
    type3,
)
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen
from lib.topolog import logger

from irb_edge_common import (
    LEAF_IDX,
    LEAF_LO,
    LEAVES,
    MEM_IRB,
    MODULE,
    ROOT,
    STATIC,
    VLL,
    VMAC4,
    VMAC6,
    VPLS,
    access_port,
    add_macvlan,
    add_svi,
    keep_learned_neighbors,
    addr,
    any_mac,
    base_dataplane,
    bd,
    check_bgp_up,
    check_kernel_neigh,
    check_mem,
    check_set_state,
    check_type2,
    check_vteps,
    config,
    ecomm,
    edit_ok,
    edit_refused,
    expect,
    kernel_neigh,
    local_fdb,
    mem_current,
    paths,
    running_services,
    services,
    set_leaf,
    set_state,
    stop_checked,
    type2,
    unique_ip,
    unique_ip6,
    unique_ll,
    unique_mac,
    vip,
    vip6,
    vpls,
    vpls_merge,
    zebra_mac,
    zebra_neigh,
)

VNIS = (100, 200)

ESI = "03:44:38:39:ff:ff:01:00:00:01"
ES_IF = "hostbond1"

HM_MAC = "02:00:00:aa:00:50"
HM_IP = "10.0.100.50"
HM_IP6 = "2001:db8:100::50"
HM_BOND = "hmbond"
# hm's bond member towards each leaf, and the leaf's ES member
HM_MEMBER = {"leaf1": "hm-eth0", "leaf2": "hm-eth1"}
LEAF_MEMBER = {"leaf1": "leaf1-eth1", "leaf2": "leaf2-eth1"}

HOSTS = {
    "h1": {
        "leaf": "leaf1",
        "port": "leaf1-eth2",
        "vni": 200,
        "ip": "10.0.200.10",
        "ip6": "2001:db8:200::10",
    },
    "h2": {
        "leaf": "leaf2",
        "port": "leaf2-eth2",
        "vni": 100,
        "ip": "10.0.100.20",
        "ip6": "2001:db8:100::20",
    },
    "h3": {
        "leaf": "leaf2",
        "port": "leaf2-eth4",
        "vni": 200,
        "ip": "10.0.200.30",
        "ip6": "2001:db8:200::30",
    },
    "hx": {
        "leaf": "leaf2",
        "port": "leaf2-eth3",
        "vni": 100,
        "ip": "10.0.100.99",
        "ip6": "2001:db8:100::99",
    },
}

# the single-homed host in VLAN 200 of each leaf: its traffic to hm is
# routed by that leaf
ROUTED = {"leaf1": "h1", "leaf2": "h3"}

# ping outputs with duplicates, reported at the end of a module
DUPS = []


def peer_of(leaf):
    return "leaf2" if leaf == "leaf1" else "leaf1"


#
# topology
#


def build_topo(tgen):
    """Leaves and spine on s1, hm dual-homed by direct links, single-homed
    hosts by direct links."""
    switch = tgen.add_switch("s1")
    for name in ("leaf1", "leaf2", "spine"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("hm", HM_IP + "/24", "via %s" % vip(100))
    for leaf in LEAVES:
        tgen.add_link(
            tgen.gears[leaf], tgen.gears["hm"], LEAF_MEMBER[leaf], HM_MEMBER[leaf]
        )
    for host, h in sorted(HOSTS.items()):
        tgen.add_host(host, "%s/24" % h["ip"], "via %s" % vip(h["vni"]))
        tgen.add_link(
            tgen.gears[h["leaf"]], tgen.gears[host], h["port"], host + "-eth0"
        )


def start(mod, dataplane, vrrpd=()):
    """Start the topology, run dataplane(leaf) on each leaf, set up the
    hosts, load frr.conf and start the daemons, vrrpd on the leaves named
    in vrrpd."""
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        if rname != "spine":
            dataplane(router)
        extra = [("bgpd", "--model")]
        if rname in vrrpd:
            extra.append("vrrpd")
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)), extra_daemons=extra
        )
    hm_setup(tgen.gears["hm"])
    for host, h in HOSTS.items():
        node = tgen.gears[host]
        node.cmd_raises("ip -6 addr add %s/64 dev %s-eth0 nodad" % (h["ip6"], host))
        node.cmd_raises("ip -6 route add default via %s" % vip6(h["vni"]))
    keep_learned_neighbors(tgen)
    tgen.start_router()
    return tgen


#
# dataplane
#


def hm_setup(hm):
    """hm's active-backup bond over both members, with its MAC, addresses
    and default routes. Peer notifications are off: the tests decide when
    the host speaks."""
    hm.cmd_raises("ip addr flush dev hm-eth0")
    hm.cmd_raises(
        "ip link add %s type bond mode active-backup miimon 100"
        " all_slaves_active 1 num_grat_arp 0" % HM_BOND
    )
    hm.cmd_raises("ip link set %s address %s" % (HM_BOND, HM_MAC))
    for member in ("hm-eth0", "hm-eth1"):
        hm.cmd_raises("ip link set %s down" % member)
        hm.cmd_raises("ip link set %s master %s" % (member, HM_BOND))
        hm.cmd_raises("ip link set %s up" % member)
    hm.cmd_raises("ip link set %s up" % HM_BOND)
    hm.cmd_raises("ip addr add %s/24 dev %s" % (HM_IP, HM_BOND))
    hm.cmd_raises("ip -6 addr add %s/64 dev %s nodad" % (HM_IP6, HM_BOND))
    hm.cmd_raises("ip route replace default via %s" % vip(100))
    hm.cmd_raises("ip -6 route add default via %s" % vip6(100))
    hm.cmd_raises("sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=0")


def es_port(leaf):
    "hostbond1 over the leaf's member, an access port of VLAN 100."
    member = LEAF_MEMBER[leaf.name]
    leaf.cmd_raises("ip link add %s type bond mode active-backup miimon 100" % ES_IF)
    leaf.cmd_raises("ip link set %s down" % member)
    leaf.cmd_raises("ip link set %s master %s" % (member, ES_IF))
    leaf.cmd_raises("ip link set %s up" % member)
    access_port(leaf, ES_IF, 100)


def mh_base(leaf):
    "Bridge, VXLAN device, ES port and single-homed host ports."
    base_dataplane(leaf, vnis=VNIS)
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")
    es_port(leaf)
    for h in HOSTS.values():
        if h["leaf"] == leaf.name:
            access_port(leaf, h["port"], h["vni"])


def mode1_kernel(leaf, vni):
    "The SVI with the shared MAC and the anycast addresses."
    svi = add_svi(leaf, vni, any_mac(vni), addrgen=False)
    addr(leaf, svi, vip(vni) + "/24")
    addr(leaf, svi, vip6(vni) + "/64")
    addr(leaf, svi, VLL + "/64")
    local_fdb(leaf, any_mac(vni), vni)


def mode2_kernel(leaf, vni):
    """The SVI with the unique MAC and addresses, the anycast set on gw<vni>
    (IPv4) and gw<vni>v6 (IPv6)."""
    name = leaf.name
    svi = add_svi(leaf, vni, unique_mac(name, vni), addrgen=False)
    addr(leaf, svi, unique_ip(name, vni) + "/24")
    addr(leaf, svi, unique_ip6(name, vni) + "/64")
    addr(leaf, svi, unique_ll(name, vni) + "/64")
    gw4 = add_macvlan(leaf, "gw%d" % vni, svi, VMAC4)
    addr(leaf, gw4, vip(vni) + "/32")
    gw6 = add_macvlan(leaf, "gw%dv6" % vni, svi, VMAC6)
    addr(leaf, gw6, vip6(vni) + "/128")
    addr(leaf, gw6, VLL + "/64")
    for mac in (unique_mac(name, vni), VMAC4, VMAC6):
        local_fdb(leaf, mac, vni)


def mode4_unique_kernel(leaf, vni):
    "The unique set of mode 4 on macvlan u<vni>, IPv4 /32 only."
    name = leaf.name
    u = add_macvlan(leaf, "u%d" % vni, "vlan%d" % vni, unique_mac(name, vni))
    addr(leaf, u, unique_ip(name, vni) + "/32")
    local_fdb(leaf, unique_mac(name, vni), vni)


def mode1_dataplane(leaf):
    mh_base(leaf)
    for vni in VNIS:
        mode1_kernel(leaf, vni)


def mode2_dataplane(leaf):
    mh_base(leaf)
    for vni in VNIS:
        mode2_kernel(leaf, vni)


def mode1_to_mode2_kernel(leaf, vni):
    """Re-layout one VNI of a leaf from mode 1 to mode 2. The bridge's
    local entries go first: once no device has a MAC, a peer that still
    advertises it is installed over the local entry."""
    leaf.cmd_raises(
        "bridge fdb del %s dev bridge vlan %d self local" % (any_mac(vni), vni)
    )
    leaf.cmd_raises("ip link del vlan%d" % vni)
    mode2_kernel(leaf, vni)


def mode2_to_mode1_kernel(leaf, vni):
    "Re-layout one VNI of a leaf from mode 2 to mode 1, local entries first."
    name = leaf.name
    for mac in (unique_mac(name, vni), VMAC4, VMAC6):
        leaf.cmd_raises("bridge fdb del %s dev bridge vlan %d self local" % (mac, vni))
    # the macvlans go with their lower device
    leaf.cmd_raises("ip link del vlan%d" % vni)
    mode1_kernel(leaf, vni)


#
# frr-services configuration
#


def irb1(vni, learning="enable"):
    "Mode 1: the anycast set on the SVI."
    return {
        "unsolicited-neighbor-learning": learning,
        "anycast": [
            {
                "name": "gw",
                "mac": any_mac(vni),
                "ipv4": [vip(vni)],
                "ipv6": {"link-local": VLL, "address": [vip6(vni)]},
            }
        ],
    }


def irb2(leaf, vni, learning="disable"):
    "Mode 2: unique on the SVI, the anycast set on macvlans."
    return {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unsolicited-neighbor-learning": learning,
        "unique": {
            "ipv4": {"address": [unique_ip(leaf, vni) + "/24"]},
            "ipv6": {
                "link-local": unique_ll(leaf, vni),
                "address": [unique_ip6(leaf, vni) + "/64"],
            },
        },
        "anycast": [
            {
                "name": "gw",
                "ipv4": [vip(vni)],
                "ipv6": {"link-local": VLL, "address": [vip6(vni)]},
            }
        ],
    }


def irb4(leaf, vni):
    "Mode 4: mode 1 plus the unique set on a macvlan."
    irb = irb1(vni)
    irb["unique"] = {
        "mac": unique_mac(leaf, vni),
        "ipv4": {"address": [unique_ip(leaf, vni) + "/32"]},
    }
    return irb


def irb_cfg(mode, leaf, vni):
    if mode == 1:
        return irb1(vni)
    if mode == 2:
        return irb2(leaf, vni)
    return irb4(leaf, vni)


def mode_services(mode, leaf):
    return services(*[vpls(vni, irb_cfg(mode, leaf, vni)) for vni in VNIS])


def put_services(leaf, tree):
    """Replace leaf's services by those of tree in one commit, its segment
    stays. The vrf entries, which hold the BGP of vrf default and the static
    routes, are no part of it: every service changes but the instance of the
    default VRF."""
    edit_ok(leaf, *beside_segments(leaf, tree))


def configure(tgen, mode):
    "Configure both leaves in mode."
    for leaf in LEAVES:
        edit_ok(tgen.gears[leaf], "merge", ROOT, mode_services(mode, leaf))


def irb_routes(mode, leaf, vni):
    "(mac, ip) of every IRB route a leaf sends for vni in mode."
    am = any_mac(vni)
    um = unique_mac(leaf, vni)
    mode1 = [(am, vip(vni)), (am, vip6(vni)), (am, VLL)]
    if mode == 1:
        return mode1
    if mode == 4:
        return mode1 + [(um, unique_ip(leaf, vni))]
    return [
        (um, unique_ip(leaf, vni)),
        (um, unique_ip6(leaf, vni)),
        (um, unique_ll(leaf, vni)),
        (VMAC4, vip(vni)),
        (VMAC6, vip6(vni)),
        (VMAC6, VLL),
    ]


def irb_entries(mode):
    "The EVPN IRB advertisement entries of one leaf in mode."
    return sum(len(irb_routes(mode, "leaf1", vni)) for vni in VNIS)


def irb_macs(leaf, vni):
    "Every MAC an IRB route of leaf may carry in any mode."
    return (any_mac(vni), unique_mac(leaf, vni), VMAC4, VMAC6)


#
# checks
#


def check_irb(tgen, mode, leaves=LEAVES, vnis=VNIS):
    """run_and_expect-compatible: the spine has exactly the IRB routes of
    mode from each leaf, all static and without the Default Gateway
    community. Routes of other MACs (hosts) are ignored, IRB routes of
    another mode are not."""
    spine = tgen.gears["spine"]
    for leaf in leaves:
        for vni in vnis:
            r = check_type2(
                spine,
                tgen.gears[leaf],
                vni,
                irb_routes(mode, leaf, vni),
                exact=True,
                only_macs=irb_macs(leaf, vni),
            )
            if r:
                return r
    return None


def check_sets(tgen, mode, leaves=LEAVES):
    "Every set of mode reads advertised."
    for leaf in leaves:
        for vni in VNIS:
            r = check_set_state(tgen.gears[leaf], vni, "advertised", "anycast")
            if r:
                return r
            if mode in (2, 4):
                r = check_set_state(tgen.gears[leaf], vni, "advertised", "unique")
                if r:
                    return r
    return None


def check_learning(leaf, value, vnis=VNIS):
    "arp_accept and accept_untracked_na of the SVIs are value."
    for vni in vnis:
        for af, knob in (("ipv4", "arp_accept"), ("ipv6", "accept_untracked_na")):
            path = "/proc/sys/net/%s/conf/vlan%d/%s" % (af, vni, knob)
            got = leaf.cmd_raises("cat %s" % path).strip()
            if got != str(value):
                return "%s: %s is %s, expected %s" % (leaf.name, path, got, value)
    return None


def check_es(leaf, up=True, peer=True, df=None):
    """zebra's view of the ES on leaf: local and oper up (or not), the
    peer leaf as ES VTEP (or not), and the DF role when df is given."""
    es = evpn_zebra_es(leaf, ESI)
    flags = es.get("flags", [])
    if "local" not in flags:
        return "%s: ES not local: %s" % (leaf.name, es)
    if up != ("operUp" in flags):
        return "%s: ES operUp %s, expected %s: %s" % (leaf.name, not up, up, flags)
    vteps = [v.get("vtep") for v in es.get("vteps", [])]
    peer_lo = LEAF_LO[peer_of(leaf.name)]
    if peer != (peer_lo in vteps):
        return "%s: ES VTEPs %s, peer %s expected %s" % (
            leaf.name,
            vteps,
            peer_lo,
            peer,
        )
    if df is not None:
        role = "df" if "df" in flags else "nonDF" if "nonDF" in flags else None
        if role != ("df" if df else "nonDF"):
            return "%s: DF role %s, expected df %s: %s" % (leaf.name, role, df, flags)
    return None


def check_es_both(tgen, df_leaf="leaf1"):
    "Both leaves have the ES up with the other as VTEP, df_leaf is DF."
    for leaf in LEAVES:
        r = check_es(tgen.gears[leaf], df=(leaf == df_leaf))
        if r:
            return r
    return None


def host_paths(tgen, origin, vni, mac, ip):
    """The spine's paths of origin's route for (mac, ip), or None when the
    route is not there."""
    routes = type2(tgen.gears["spine"], tgen.gears[origin], vni) or {}
    route = routes.get((mac, ip))
    return None if route is None else paths(route)


def check_host_route(tgen, origin, vni, ip, mac=HM_MAC, esi=ESI, present=True):
    """origin's MAC/IP route of a host as the spine has it: present, not
    static (a learned host is mobile), with esi as ESI (None: without
    one)."""
    ps = host_paths(tgen, origin, vni, mac, ip)
    if not present:
        return (
            None
            if ps is None
            else "%s: host route %s %s still there: %s"
            % (
                origin,
                mac,
                ip,
                ps,
            )
        )
    if ps is None:
        return "%s: no host route %s %s" % (origin, mac, ip)
    for p in ps:
        e = ecomm(p)
        if "sticky" in e:
            return "%s: host route %s %s is sticky: %s" % (origin, mac, ip, e)
        if p.get("esi") != esi:
            return "%s: host route %s %s has ESI %s, expected %s" % (
                origin,
                mac,
                ip,
                p.get("esi"),
                esi,
            )
    return None


def mobility_seq(tgen, origin, vni, ip, mac=HM_MAC):
    "The MAC mobility sequence of origin's host route, 0 without MM."
    ps = host_paths(tgen, origin, vni, mac, ip) or []
    for p in ps:
        m = re.search(r"MM:(\d+)", ecomm(p))
        if m:
            return int(m.group(1))
    return 0


def check_claimed(tgen, leaf, ip, claimed):
    "leaf's route of hm's address says that hm is active there, or it does not."
    got = [ecomm(p) for p in host_paths(tgen, leaf, 100, HM_MAC, ip) or []]
    if any("Proxy" not in e for e in got) != claimed:
        return "%s: route of %s is %s, expected claimed %s" % (leaf, ip, got, claimed)
    return None


def check_zebra_host(leaf, vni, ip, mac=HM_MAC, kind="local", active=None):
    """zebra's neighbor entry of a host on leaf: of type kind with mac.
    active True: not local-inactive, i.e. learned on this leaf. active
    False: local-inactive, i.e. known only from the ES peer's route."""
    n = zebra_neigh(leaf, vni, ip)
    if not n or n.get("type") != kind or n.get("mac") != mac:
        return "%s vni %d %s: %s, expected %s %s" % (leaf.name, vni, ip, n, kind, mac)
    if active is True and n.get("localInactive"):
        return "%s vni %d %s: local-inactive: %s" % (leaf.name, vni, ip, n)
    if active is False and not n.get("localInactive"):
        return "%s vni %d %s: not local-inactive: %s" % (leaf.name, vni, ip, n)
    return None


def check_no_peer(leaf, vni, ip):
    "zebra's neighbor entry of a host on leaf is local, and no peer has it or had it."
    n = zebra_neigh(leaf, vni, ip)
    peer = ("peerActive", "peerProxy", "peerActiveHold")
    if not n or n.get("type") != "local" or any(k in n for k in peer):
        return "%s vni %d %s: %s, expected no word of a peer" % (leaf.name, vni, ip, n)
    return None


def check_zebra_hm_mac(leaf, kind="local"):
    "zebra's MAC entry of hm on leaf, local on the ES or remote."
    m = zebra_mac(leaf, 100, HM_MAC)
    if not m or m.get("type") != kind:
        return "%s: hm MAC %s, expected %s" % (leaf.name, m, kind)
    if kind == "local" and m.get("esi") != ESI:
        return "%s: hm MAC not on the ES: %s" % (leaf.name, m)
    return None


def run_ping(node, target, vrf=None, count=1, broadcast=False):
    "ping output, duplicates recorded in DUPS."
    cmd = "ping %s-c %d -i 0.3 -W 1 %s" % (
        "-6 " if ":" in target else "",
        count,
        target,
    )
    if broadcast:
        cmd = "ping -b -c %d -i 0.5 -W 1 %s" % (count, target)
    if vrf:
        cmd = "ip vrf exec %s %s" % (vrf, cmd)
    out = node.run(cmd)
    if "DUP!" in out:
        DUPS.append("%s -> %s: %s" % (node.name, target, out.strip()))
    return out


def ping(node, target, vrf=None):
    "run_and_expect-compatible: None when one ping gets through."
    out = run_ping(node, target, vrf)
    return None if " 0% packet loss" in out or "1 received" in out else out


def leaf_ping(leaf, target):
    return ping(leaf, target, vrf="t10")


def expect_answer(leaf, vni, ip):
    """leaf asks the host itself, so what it has is not only its peer's word.
    zebra writes the row of a peer's host as stale, and the kernel asks 5 s
    behind the first packet."""

    def answers():
        leaf_ping(leaf, ip)
        return check_zebra_host(leaf, vni, ip, active=True)

    expect(answers)


def report_dups(what):
    "Turn the duplicates seen so far into a warning, do not fail."
    if DUPS:
        msg = "%s: %d ping(s) with duplicates: %s" % (what, len(DUPS), " | ".join(DUPS))
        logger.warning(msg)
        warnings.warn(msg)
    del DUPS[:]


def bum_dups(tgen):
    """Broadcast pings from h2 into VLAN 100: the number of replies hm gives
    per request. hm receives each broadcast once per leaf that delivers it
    onto the ES, so 2 means the non-DF and local bias filtering is not
    done (the Linux dataplane does not enforce it)."""
    h2 = tgen.gears["h2"]
    out = h2.run("ping -b -c 3 -i 0.5 -W 1 10.0.100.255")
    seqs = {}
    for line in out.splitlines():
        m = re.search(r"from %s: icmp_seq=(\d+)" % re.escape(HM_IP), line)
        if m:
            seqs[m.group(1)] = seqs.get(m.group(1), 0) + 1
    return max(seqs.values()) if seqs else 0, out


def hm_active(hm):
    "The active member of hm's bond."
    out = hm.cmd_raises("ip -d -j link show dev %s" % HM_BOND)
    return json.loads(out)[0]["linkinfo"]["info_data"].get("active_slave")


def set_active(tgen, leaf):
    "Make hm send on its member towards leaf."
    hm = tgen.gears["hm"]
    member = HM_MEMBER[leaf]
    bond.send_on(hm, HM_BOND, member)

    def _check():
        got = hm_active(hm)
        return (
            None
            if got == member
            else "hm active member %s, expected %s" % (got, member)
        )

    expect(_check)


_alias = [0]


def new_alias(tgen):
    """A fresh IPv4 and IPv6 address on hm that no leaf has resolved yet,
    so the next leaf-initiated ping starts a new resolution."""
    hm = tgen.gears["hm"]
    _alias[0] += 1
    n = 100 + _alias[0]
    ip, ip6 = "10.0.100.%d" % n, "2001:db8:100::%d" % n
    hm.cmd_raises("ip addr add %s/24 dev %s" % (ip, HM_BOND))
    hm.cmd_raises("ip -6 addr add %s/64 dev %s nodad" % (ip6, HM_BOND))
    return ip, ip6


def resolve(tgen, requester, via, family):
    """requester resolves a fresh address of hm while hm sends on its member
    towards via: a ping from requester starts the resolution, the reply
    may not come back to it. Returns the address once requester's kernel
    has it resolved to hm's MAC."""
    set_active(tgen, via)
    ip4, ip6 = new_alias(tgen)
    target = ip4 if family == "ipv4" else ip6
    req = tgen.gears[requester]

    def resolved():
        leaf_ping(req, target)
        return check_kernel_neigh(req, "vlan100", target, HM_MAC)

    expect(resolved)
    return target


def loss_probe(tgen, src, target, what, seconds=3):
    """Ten echo requests a second from src to target for seconds. Returns how
    many got no reply. Duplicates are recorded in DUPS."""
    out = tgen.gears[src].cmd_raises(
        "%s %s %s %d"
        % (sys.executable, os.path.join(CWD, "echo_sender.py"), target, seconds)
    )
    result = json.loads(out)
    if result["duplicates"]:
        DUPS.append("%s -> %s: %s" % (src, target, result))
    if result["lost"]:
        logger.warning("%s: %s -> %s: %s", what, src, target, result)
    return len(result["lost"])


def hx_is_hm(tgen):
    "hx on leaf2-eth3 has hm's MAC and addresses from now on, and speaks."
    hx = tgen.gears["hx"]
    hx.cmd_raises("ip addr flush dev hx-eth0")
    hx.cmd_raises("ip link set hx-eth0 down")
    hx.cmd_raises("ip link set hx-eth0 address %s" % HM_MAC)
    hx.cmd_raises("ip link set hx-eth0 up")
    hx.cmd_raises("ip addr add %s/24 dev hx-eth0" % HM_IP)
    hx.cmd_raises("ip -6 addr add %s/64 dev hx-eth0 nodad" % HM_IP6)
    hx.cmd_raises("ip route replace default via %s" % vip(100))
    hx.cmd_raises("ip -6 route replace default via %s" % vip6(100))
    hx.run("ip neigh flush all")
    expect(ping, hx, vip(100))


def hm_announce(tgen):
    """hm sends through its active member (a gateway ping), so the leaf
    behind it learns hm's MAC locally."""
    hm = tgen.gears["hm"]
    hm.run("ip neigh flush dev %s" % HM_BOND)
    expect(ping, hm, vip(100))


#
# cases shared by the per-mode modules
#


def gw_macs(mode, vni=100):
    "The MAC a host resolves each gateway address of vni to in mode."
    if mode == 2:
        return {vip(vni): VMAC4, vip6(vni): VMAC6}
    return {vip(vni): any_mac(vni), vip6(vni): any_mac(vni)}


def case_config_loads(tgen):
    "frr.conf of every router, the YANG section included, loaded without a refusal."
    for router in tgen.routers().values():
        config_loads_ok(router)


def case_convergence(tgen):
    """Both leaves see each other as remote VTEP, and both have the ES up
    with the other as ES VTEP. leaf1 is the DF."""
    expect(check_vteps, tgen, count=60)
    expect(check_bgp_up, tgen, count=60)
    expect(check_es_both, tgen, count=60)


def case_config(tgen, mode, learning):
    """Both leaves take the configuration of mode and advertise its IRB
    routes, the non-DF leaf2 as well as the DF leaf1."""
    configure(tgen, mode)
    expect(check_irb, tgen, mode)
    expect(check_sets, tgen, mode)
    for leaf in LEAVES:
        expect(check_learning, tgen.gears[leaf], learning)
        expect(check_mem, tgen.gears[leaf], MEM_IRB, irb_entries(mode))
    expect(check_es_both, tgen)


def case_hm_gateway(tgen, mode, leaf):
    """hm sending on its member towards leaf resolves both gateway addresses
    to the gateway MAC of mode. Both leaves then hold hm's MAC as local on
    the ES: one learned it, the other synced it from the ESI route."""
    hm = tgen.gears["hm"]
    set_active(tgen, leaf)
    hm.run("ip neigh flush dev %s" % HM_BOND)
    for gw, mac in gw_macs(mode).items():
        expect(ping, hm, gw)
        expect(check_kernel_neigh, hm, HM_BOND, gw, mac)
    for name in LEAVES:
        expect(check_zebra_hm_mac, tgen.gears[name])


def case_reply_on_peer(tgen, mode, requester, family):
    """requester resolves hm while hm sends towards the peer. Returns the
    address. The checks common to all modes: the routed host behind the
    requester reaches hm, the IRB routes are unchanged."""
    target = resolve(tgen, requester, peer_of(requester), family)
    expect(ping, tgen.gears[ROUTED[requester]], target)
    expect(check_irb, tgen, mode)
    return target


def case_reply_local(tgen, mode, requester, family):
    """requester resolves hm while hm sends towards it: it learns hm itself
    and advertises it with the ESI, the peer syncs it, and the
    requester's own ping and its routed host's pings get through."""
    target = resolve(tgen, requester, requester, family)
    expect(check_zebra_host, tgen.gears[requester], 100, target, active=True)
    expect(check_host_route, tgen, requester, 100, target)
    expect(check_zebra_host, tgen.gears[peer_of(requester)], 100, target)
    expect(leaf_ping, tgen.gears[requester], target)
    expect(ping, tgen.gears[ROUTED[requester]], target)
    expect(check_irb, tgen, mode)
    return target


def case_data_plane(tgen, leaf):
    """With hm sending towards leaf, h1 and h3 (routed by leaf1 and leaf2)
    and h2 (bridged at leaf2) reach hm and back, IPv4 and IPv6."""
    set_active(tgen, leaf)
    hm = tgen.gears["hm"]
    for host in ("h1", "h2", "h3"):
        h = tgen.gears[host]
        for dst in (HM_IP, HM_IP6):
            expect(ping, h, dst)
        for dst in (HOSTS[host]["ip"], HOSTS[host]["ip6"]):
            expect(ping, hm, dst)


def case_bum(tgen, what):
    """BUM from h2 reaches hm through both leaves when the dataplane does
    no non-DF filtering or local bias. Reported, not failed. hm must
    answer at least once."""
    set_active(tgen, "leaf2")
    n, out = bum_dups(tgen)
    logger.info("%s: broadcast ping from h2, %d replies of hm per request", what, n)
    if n > 1:
        warnings.warn("%s: hm got each VLAN 100 broadcast %d times" % (what, n))
    assert n >= 1, out


def case_bum_once(tgen):
    """Each broadcast of h2 into VLAN 100 reaches hm once: leaf2 bridges it
    onto the segment from its local port, and leaf1, which has it from
    leaf2, a VTEP of the same segment, does not put it there."""
    expect(check_es_both, tgen, count=60)
    set_active(tgen, "leaf2")
    n, out = bum_dups(tgen)
    assert n >= 1, out
    assert n == 1, "hm answered each broadcast of h2 up to %d times: %s" % (n, out)


def segment_down_checks(tgen, mode, down, leaf_pings):
    """down has lost the segment: the other leaf has it with no ES peer and
    is DF, the IRB routes of both leaves are unchanged, hm is advertised
    by the other leaf with the ESI, every path to hm works, and down
    still resolves hm over the peer, without a claim that hm is there.
    leaf_pings: down's own pings to hm must get through."""
    up = peer_of(down)
    expect(check_es, tgen.gears[down], up=False)
    expect(check_es, tgen.gears[up], peer=False, df=True, count=60)
    hm_announce(tgen)
    expect(check_irb, tgen, mode)
    expect(check_sets, tgen, mode)
    expect(check_host_route, tgen, up, 100, HM_IP)
    logger.info(
        "%s's paths of hm with the segment down: %s",
        down,
        host_paths(tgen, down, 100, HM_MAC, HM_IP),
    )
    for host in ("h1", "h2", "h3"):
        for dst in (HM_IP, HM_IP6):
            expect(ping, tgen.gears[host], dst)
    for family in ("ipv4", "ipv6"):
        target = resolve(tgen, down, up, family)
        if mode != 2:
            expect(check_host_route, tgen, up, 100, target)
        expect(ping, tgen.gears[ROUTED[down]], target)
        # in mode 2 the reply goes to down's own MAC. What it hears by the
        # network says of no host that it is active at down's segment port
        expect(check_claimed, tgen, down, target, False)
        if leaf_pings:
            expect(leaf_ping, tgen.gears[down], target)


def segment_back(tgen, mode):
    "The segment is back on both leaves, and so is everything else."
    expect(check_es_both, tgen, count=60)
    expect(check_irb, tgen, mode)
    expect(check_sets, tgen, mode)
    hm_announce(tgen)
    for host in ("h1", "h2", "h3"):
        expect(ping, tgen.gears[host], HM_IP)


def case_member_down(tgen, mode, leaf_pings):
    """leaf1's ES member goes down while hm sends towards leaf1: hm fails
    over to leaf2, and nothing of the IRB changes."""
    leaf1 = tgen.gears["leaf1"]
    set_active(tgen, "leaf1")
    leaf1.cmd_raises("ip link set %s down" % LEAF_MEMBER["leaf1"])

    def failed_over():
        got = hm_active(tgen.gears["hm"])
        return None if got == HM_MEMBER["leaf2"] else "hm still on %s" % got

    expect(failed_over)
    segment_down_checks(tgen, mode, "leaf1", leaf_pings)
    leaf1.cmd_raises("ip link set %s up" % LEAF_MEMBER["leaf1"])
    segment_back(tgen, mode)


def case_bond_down(tgen, mode, leaf_pings):
    """leaf2's ES bond goes down (its member stays up) while hm sends
    towards leaf1."""
    leaf2 = tgen.gears["leaf2"]
    set_active(tgen, "leaf1")
    leaf2.cmd_raises("ip link set %s down" % ES_IF)
    segment_down_checks(tgen, mode, "leaf2", leaf_pings)
    leaf2.cmd_raises("ip link set %s up" % ES_IF)
    segment_back(tgen, mode)


def neigh_uptime(leaf, vni, ip):
    "Seconds since zebra created its neighbor entry of ip, None without one."
    n = zebra_neigh(leaf, vni, ip)
    up = (n or {}).get("uptime", "")
    m = re.fullmatch(r"(\d+):(\d+):(\d+)", up)
    if not m:
        return None if not n else 10**6
    h, mi, s = (int(x) for x in m.groups())
    return h * 3600 + mi * 60 + s


def es_config(leaf, add):
    "Configure or remove the ES on hostbond1 of leaf."
    if not add:
        no_segment_ok(leaf, ES_IF)
        return
    preference = 50000 if leaf.name == "leaf1" else None
    segment_ok(leaf, ES_IF, type3("44:38:39:ff:ff:01", 1), preference=preference)


def segment_mode(tgen, mode):
    "The mode of the ES on both leaves."
    entry = {"name": ES_IF, "mode": mode}
    for leaf in LEAVES:
        edit_ok(
            tgen.gears[leaf],
            "merge",
            segment_path(ES_IF),
            {"frr-services:ethernet-segment": [entry]},
        )


def diag(tgen, what):
    "Log the leaves' and hm's dataplane state of hm, for a failing step."
    for leaf in LEAVES:
        node = tgen.gears[leaf]
        for cmd in (
            "bridge fdb show | grep -i %s" % HM_MAC,
            "ip neigh show | grep '%s '" % HM_IP,
            "ip -d link show dev %s" % ES_IF,
        ):
            logger.info("%s %s: %s\n%s", what, leaf, cmd, node.run(cmd))
    hm = tgen.gears["hm"]
    logger.info("%s hm: active %s\n%s", what, hm_active(hm), hm.run("ip neigh"))


def stop(tgen):
    """Stop the topology after taking the ES down on both leaves.

    Works around a bgpd leak outside the IRB engine: bgp_evpn_es_free()
    (bgpd/bgp_evpn_mh.c) deletes es_vtep_list without freeing the VTEPs
    the imported Type-4 routes still hold (ESR reference), and both an ES
    deleted while it has a remote VTEP and the shutdown path
    (bgp_evpn_mh_finish) get there, so a remote ES VTEP leaks
    (bgp_evpn_es_vtep_new). With the ES oper-down on both leaves each
    withdraws its ES routes while the other still has the ES local, so
    the VTEPs are released the normal way before shutdown."""
    try:
        for leaf in LEAVES:
            tgen.gears[leaf].run("ip link set %s down" % ES_IF)

        def released():
            for leaf in LEAVES:
                es = tgen.gears[leaf].vtysh_cmd(
                    "show bgp l2vpn evpn es %s json" % ESI, isjson=True
                )
                if es.get("vteps"):
                    return "%s: bgpd still has ES VTEPs: %s" % (leaf, es)
            return None

        topotest.run_and_expect(released, None, count=60, wait=1)
    except Exception as e:  # pylint: disable=broad-except
        logger.warning("ES release before shutdown failed: %s", e)
    stop_checked(tgen)
