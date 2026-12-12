# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Shared topology, dataplane and checks of the bgp_evpn_irb_vrrp modules.

A gateway pair gw1 and gw2, leaf3 which only bridges, and a spine route
reflector without VNIs, all on one segment. h1 is behind gw1, h2 behind gw2
and h3 behind leaf3, all three in VNI 100. The spine is the vantage point
for what a node sends.

Each node has VRF t10, a VLAN-aware bridge and one VXLAN device carrying
VNI 100 (VLAN 100) and VNI 200 (VLAN 200). On the gateways:

- VNI 100 holds the redundancy-mode vrrp set "gw" with group-id 2. The SVI
  vlan100 carries the node's unique MAC and addresses
  (unique-on-interface svi), the macvlan vr100 the set's IPv4 address with
  00:00:5e:00:01:02, the macvlan vr100v6 its IPv6 addresses with
  00:00:5e:00:02:02.
- VNI 200 is the bridge domain for routed traffic: the unique set on
  vlan200 and an all-active set on the macvlan gw200 (00:00:5e:00:01:01).

The bridge domains are configured as frr-services JSON through the MD-CLI's
edit command, with the helpers of bgp_evpn_irb_edge/irb_edge_common.py.
"""

import json
import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))

# pylint: disable=C0413,W0611
from irb_edge_common import (
    MODULE,
    ROOT,
    VPLS,
    access_port,
    add_macvlan,
    add_svi,
    addr,
    base_dataplane,
    bd,
    check_mem,
    check_set_state,
    check_type2,
    datastore,
    edit_ok,
    edit_refused,
    edits_ok,
    expect,
    holds,
    keep_learned_neighbors,
    local_fdb,
    services,
    set_leaf,
    set_state,
    stop_checked,
    type2,
    vpls,
    vpls_merge,
)
from lib.evpn import evpn_verify_vni_remote_vteps
from lib.topogen import Topogen

GATEWAYS = ("gw1", "gw2")
NODES = ("gw1", "gw2", "leaf3")
NODE_IDX = {"gw1": 1, "gw2": 2, "leaf3": 3}
NODE_LO = {
    "gw1": "10.10.10.1",
    "gw2": "10.10.10.2",
    "leaf3": "10.10.10.3",
    "spine": "10.10.10.254",
}

VNI = 100  # the bridge domain of the vrrp set
ROUTED_VNI = 200
GROUP_ID = 2
VRRP_MAC4 = "00:00:5e:00:01:%02x" % GROUP_ID
VRRP_MAC6 = "00:00:5e:00:02:%02x" % GROUP_ID
VMAC4_200 = "00:00:5e:00:01:01"
VLL = "fe80::1"
VRRP_DEV4 = "vr%d" % VNI
VRRP_DEV6 = "vr%dv6" % VNI

HOSTS = {
    "h1": {"node": "gw1", "vni": VNI, "ip": "10.0.100.21"},
    "h2": {"node": "gw2", "vni": VNI, "ip": "10.0.100.22"},
    "h3": {"node": "leaf3", "vni": VNI, "ip": "10.0.100.23"},
}


def unique_mac(node, vni):
    return "02:be:ef:00:%02x:%02x" % (NODE_IDX[node], vni & 0xFF)


def unique_ip(node, vni):
    return "10.0.%d.%d" % (vni, 10 + NODE_IDX[node])


def unique_ip6(node, vni):
    return "2001:db8:%d::%d" % (vni, 10 + NODE_IDX[node])


def unique_ll(node, vni):
    return "fe80::%d:%d" % (vni, 10 + NODE_IDX[node])


def vip(vni):
    return "10.0.%d.1" % vni


def vip6(vni):
    return "2001:db8:%d::1" % vni


#
# topology
#


def build_topo(tgen):
    "The nodes and the spine on s1, a host behind each node."
    switch = tgen.add_switch("s1")
    for name in NODES + ("spine",):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    for i, (host, h) in enumerate(sorted(HOSTS.items())):
        tgen.add_host(host, "%s/24" % h["ip"], "via %s" % vip(h["vni"]))
        switch = tgen.add_switch("s%d" % (i + 2))
        switch.add_link(tgen.gears[h["node"]])
        switch.add_link(tgen.gears[host])


def start(mod, dataplane, vrrpd=()):
    """Start the topology, run dataplane(node) on each node but the spine,
    load frr.conf and start the daemons, bgpd in model mode, vrrpd on the
    nodes named in vrrpd."""
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        if rname != "spine":
            dataplane(router)
        extra = [("bgpd", "--model")]
        if rname in vrrpd:
            extra.append("vrrpd")
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % rname), extra_daemons=extra
        )
    keep_learned_neighbors(tgen)
    tgen.start_router()
    return tgen


#
# dataplane
#


def host_ports(node):
    "The node's host access port, in the host's VLAN."
    for h in HOSTS.values():
        if h["node"] == node.name:
            access_port(node, "%s-eth1" % node.name, h["vni"])


def node_dataplane(node):
    "VRF, bridge, VXLAN device and host port of a node."
    base_dataplane(node, local=NODE_LO[node.name])
    host_ports(node)


# vrrpd listens on the SVI: the macvlans of a vrrp set are in mode bridge
VRRP_MODE = "bridge"


def vrrp_devices(node, vni=VNI):
    """The SVI with the node's unique MAC and addresses, and a macvlan per
    family of the vrrp set with its VRRP MAC and addresses, in mode
    bridge. No local FDB entry for the VRRP MACs: zebra owns the bridge's
    handling of them."""
    name = node.name
    svi = add_svi(node, vni, unique_mac(name, vni))
    addr(node, svi, unique_ip(name, vni) + "/24")
    addr(node, svi, unique_ip6(name, vni) + "/64")
    local_fdb(node, unique_mac(name, vni), vni)
    dev4 = add_macvlan(node, VRRP_DEV4, svi, VRRP_MAC4, mode=VRRP_MODE)
    addr(node, dev4, vip(vni) + "/32")
    dev6 = add_macvlan(node, VRRP_DEV6, svi, VRRP_MAC6, mode=VRRP_MODE)
    addr(node, dev6, VLL + "/64")
    addr(node, dev6, vip6(vni) + "/128")


def routed_devices(node, vni=ROUTED_VNI):
    "The SVI with the node's unique set, the all-active set on gw<vni>."
    name = node.name
    svi = add_svi(node, vni, unique_mac(name, vni))
    addr(node, svi, unique_ip(name, vni) + "/24")
    local_fdb(node, unique_mac(name, vni), vni)
    gw = add_macvlan(node, "gw%d" % vni, svi, VMAC4_200)
    addr(node, gw, vip(vni) + "/32")
    local_fdb(node, VMAC4_200, vni)


def gateway_dataplane(node):
    node_dataplane(node)
    vrrp_devices(node)
    routed_devices(node)


#
# frr-services configuration
#


def vrrp_set(vrrp=None, name="gw", v4=True, v6=True, vni=VNI, **kw):
    """A redundancy-mode vrrp set: the vrrp container (group-id GROUP_ID
    unless vrrp has one), the set's IPv4 and IPv6 addresses as v4 and v6
    say, more leaves from kw."""
    s = {"name": name, "redundancy-mode": "vrrp"}
    s["vrrp"] = dict({"group-id": GROUP_ID}, **(vrrp or {}))
    if v4:
        s["ipv4"] = [vip(vni)]
    if v6:
        s["ipv6"] = {"link-local": VLL, "address": [vip6(vni)]}
    s.update(kw)
    return s


def irb_vrrp(node, vni=VNI, sets=None):
    "The IRB of the vrrp bridge domain: unique set on the SVI, sets."
    return {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {
            "ipv4": {"address": [unique_ip(node, vni) + "/24"]},
            "ipv6": {"address": [unique_ip6(node, vni) + "/64"]},
        },
        "anycast": sets if sets is not None else [vrrp_set()],
    }


def irb_routed(node, vni=ROUTED_VNI):
    "The IRB of the routed bridge domain: unique set, an all-active set."
    return {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {"ipv4": {"address": [unique_ip(node, vni) + "/24"]}},
        "anycast": [{"name": "gw", "ipv4": [vip(vni)]}],
    }


def gateway_services(node, sets=None):
    return services(
        vpls(VNI, irb_vrrp(node, sets=sets)), vpls(ROUTED_VNI, irb_routed(node))
    )


#
# checks
#


def check_vteps(tgen, vnis=(VNI, ROUTED_VNI)):
    "Every node sees the other two as remote VTEPs on every VNI."
    for name in NODES:
        peers = [NODE_LO[n] for n in NODES if n != name]
        r = evpn_verify_vni_remote_vteps(tgen.gears[name], list(vnis), peers)
        if r is not None:
            return "%s: %s" % (name, r)
    return None


def anycast_oper(node, vni, name="gw"):
    "The operational state and configuration of an anycast set, from get-data."
    out = node.vtysh_cmd(
        "show mgmt get-data %s with-config json" % VPLS.format(bd(vni)), isjson=True
    )
    for l3vpn in out.get(MODULE, {}).get("l3vpn", []):
        for v in l3vpn.get("vpls", []):
            for a in v.get("irb", {}).get("anycast", []):
                if a["name"] == name:
                    return a
    return {}


def protodown(node, dev):
    """(kernel, zebra) protodown of dev: the kernel's proto_down flag, and
    zebra's protodown state with its reasons."""
    k = json.loads(node.cmd_raises("ip -d -j link show dev %s" % dev))[0]
    z = node.vtysh_cmd("show interface %s json" % dev, isjson=True).get(dev, {})
    return k.get("proto_down", False), z.get("protodown"), z.get("protodownReason")


def check_protodown(node, dev, down=True):
    """dev is protodown with the reason of zebra's services engine in the
    kernel and in zebra, or (down False) not protodown at all."""
    kernel, zebra, reason = protodown(node, dev)
    if down and (not kernel or zebra != "on" or "services" not in (reason or "")):
        return "%s %s: kernel %s, zebra %s %s, expected protodown for the set" % (
            node.name,
            dev,
            kernel,
            zebra,
            reason,
        )
    if not down and (kernel or zebra == "on"):
        return "%s %s: kernel %s, zebra %s %s, expected up" % (
            node.name,
            dev,
            kernel,
            zebra,
            reason,
        )
    return None


#
# what the gateways advertise
#


def unique_routes(gw, vni=VNI):
    "The routes of gw's unique set in vni, without its auto link-local."
    if vni == VNI:
        return [
            (unique_mac(gw, vni), unique_ip(gw, vni)),
            (unique_mac(gw, vni), unique_ip6(gw, vni)),
        ]
    return [(unique_mac(gw, vni), unique_ip(gw, vni))]


def check_routes(spine, gw, vni_macs):
    """The spine has gw's unique routes in both VNIs, and of the VRRP and
    auto MACs (00:00:5e:00:...) exactly those of vni_macs ({vni: [MAC, ...]})."""
    for vni in (VNI, ROUTED_VNI):
        r = check_type2(spine, gw, vni, present=unique_routes(gw.name, vni))
        if r:
            return r
        # the VRRP and auto MACs, not the hosts the node learned
        got = {
            k[0]
            for k in (type2(spine, gw, vni) or {})
            if k[0].startswith("00:00:5e:00:")
        }
        want = set(vni_macs.get(vni, ()))
        if got != want:
            return "%s vni %d: anycast MACs %s, expected %s" % (
                gw.name,
                vni,
                sorted(got),
                sorted(want),
            )
    return None


# routes of the standard state: the vrrp set serves nowhere, the
# all-active set of the routed bridge domain everywhere
STD = {ROUTED_VNI: [VMAC4_200]}


def check_std(tgen, gw):
    return check_routes(tgen.gears["spine"], tgen.gears[gw], STD)


def check_std_all(tgen):
    for gw in GATEWAYS:
        r = check_std(tgen, gw)
        if r:
            return r
    return None


def vrrp_oper(node, vni=VNI, name="gw"):
    return anycast_oper(node, vni, name).get("vrrp", {})


def check_standby(
    node, vni=VNI, name="gw", families=("ipv4", "ipv6"), detail="vrrpd is not connected"
):
    """The vrrp set name stands by on node: advertise-state standby, every
    family of families in initialize, state-detail detail."""
    r = check_set_state(node, vni, "standby", "anycast", name)
    if r:
        return r
    oper = vrrp_oper(node, vni, name)
    for fam in ("ipv4", "ipv6"):
        want = "initialize" if fam in families else None
        if oper.get("%s-state" % fam) != want:
            return "%s %s %s: %s-state %s, expected %s" % (
                node.name,
                bd(vni),
                name,
                fam,
                oper.get("%s-state" % fam),
                want,
            )
    if oper.get("state-detail") != detail:
        return "%s %s %s: state-detail %r, expected %r" % (
            node.name,
            bd(vni),
            name,
            oper.get("state-detail"),
            detail,
        )
    return None


def check_held(node, devs=(VRRP_DEV4, VRRP_DEV6), down=True):
    for dev in devs:
        r = check_protodown(node, dev, down)
        if r:
            return r
    return None
