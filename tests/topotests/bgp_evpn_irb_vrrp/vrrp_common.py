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

import functools
import json
import os
import socket
import subprocess
import sys

from scapy.all import rdpcap
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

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
    DELIVERY_PREF,
    bd,
    bridge_local,
    check_mem,
    check_set_state,
    check_type2,
    datastore,
    edit_ok,
    edit_refused,
    edits_ok,
    expect,
    delivery_handle,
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
    zebra_filter,
    zebra_mac,
)
from irb_edge_common import check_delivery as _check_delivery
from irb_edge_common import ingress_filters as _ingress_filters
from lib.evpn import evpn_verify_vni_remote_vteps
from lib.held_zebra import SlowDataplane  # noqa: F401
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import Topogen, get_topogen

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
SVI = "vlan%d" % VNI
DEV_MAC = {VRRP_DEV4: VRRP_MAC4, VRRP_DEV6: VRRP_MAC6}
FAMILIES = ("ipv4", "ipv6")

HOSTS = {
    "h1": {"node": "gw1", "vni": VNI, "ip": "10.0.100.21"},
    "h2": {"node": "gw2", "vni": VNI, "ip": "10.0.100.22"},
    "h3": {"node": "leaf3", "vni": VNI, "ip": "10.0.100.23"},
}

# a host in the routed bridge domain, for the modules that route to it
ROUTED_HOST = {"h4": {"node": "leaf3", "vni": ROUTED_VNI, "ip": "10.0.200.24"}}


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


def build_topo(tgen, hosts=None):
    """The nodes and the spine on s1, a host behind each node, each host of
    hosts (HOSTS unless given) on its own switch to its node."""
    switch = tgen.add_switch("s1")
    for name in NODES + ("spine",):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    for i, (host, h) in enumerate(sorted((hosts or HOSTS).items())):
        tgen.add_host(host, "%s/24" % h["ip"], "via %s" % vip(h["vni"]))
        switch = tgen.add_switch("s%d" % (i + 2))
        switch.add_link(tgen.gears[h["node"]])
        switch.add_link(tgen.gears[host])


def start(mod, dataplane, vrrpd=(), hosts=None, sharpd=()):
    """Start the topology with the hosts of hosts (HOSTS unless given), run
    dataplane(node) on each node but the spine, load frr.conf and start
    the daemons, bgpd in model mode, vrrpd on the nodes named in vrrpd,
    sharpd on those named in sharpd."""
    tgen = Topogen(functools.partial(build_topo, hosts=hosts), mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        if rname != "spine":
            dataplane(router)
        extra = [("bgpd", "--model")]
        if rname in vrrpd:
            extra.append("vrrpd")
        if rname in sharpd:
            extra.append("sharpd")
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
    for v in out.get(MODULE, {}).get("vpls", []):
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


def check_admin_down(node, dev, families=FAMILIES):
    """dev, a device of the set on node, is administratively down: the
    set's instances of families are not bound and in initialize,
    state-detail and advertise-detail name dev, advertise-state is
    admin-down, and dev is protodown for the set."""
    why = "%s is administratively down" % dev
    oper = vrrp_oper(node)
    for fam in families:
        if oper.get("%s-state" % fam) != "initialize":
            return "%s: %s-state %s, expected initialize (%s)" % (
                node.name,
                fam,
                oper.get("%s-state" % fam),
                oper,
            )
    if why not in (oper.get("state-detail") or ""):
        return "%s: state-detail %r, expected %r in it" % (
            node.name,
            oper.get("state-detail"),
            why,
        )
    r = check_set_state(node, VNI, "admin-down", "anycast", "gw", detail=why)
    if r:
        return r
    return check_protodown(node, dev)


def ingress_filters(node, dev=SVI):
    return _ingress_filters(node, dev)


def check_delivery(node, mac, serving, vni=VNI, dev=SVI):
    return _check_delivery(node, mac, serving, vni, dev)


def check_remote_mac(node, mac, master, vni=VNI):
    "node has the master's route for mac installed: a remote MAC toward it."
    m = zebra_mac(node, vni, mac)
    if not m or m.get("type") != "remote" or m.get("remoteVtep") != NODE_LO[master]:
        return "%s: %s is %s, expected remote toward %s" % (
            node.name,
            mac,
            m,
            master,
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
    """devs are protodown for the set (down False: not protodown). A held
    device's MAC is not delivered locally."""
    for dev in devs:
        r = check_protodown(node, dev, down)
        if r:
            return r
        if down:
            r = check_delivery(node, DEV_MAC[dev], False)
            if r:
                return r
    return None


#
# the VRRP roles
#


def vrrpd_router(node, vrid=GROUP_ID, ifname=SVI, services=None):
    """vrrpd's virtual router vrid on ifname (show vrrp json), None without
    one. A set's router and a classic group can share vrid on ifname:
    services True takes the set's, False the classic one, None either."""
    for vr in node.vtysh_cmd("show vrrp json", isjson=True):
        if vr.get("vrid") != vrid or vr.get("interface") != ifname:
            continue
        if services is None or services == ("servicesSet" in vr):
            return vr
    return None


def vrrpd_instance(node, family, vrid=GROUP_ID, ifname=SVI):
    "The v4 or v6 part of the set's virtual router in vrrpd, {} without one."
    return (vrrpd_router(node, vrid, ifname, services=True) or {}).get(
        "v4" if family == "ipv4" else "v6", {}
    )


def check_role(node, role, families=FAMILIES):
    """The set's VRRP instances of families are in role (master, backup)
    on node: in zebra's oper state and in vrrpd's own."""
    oper = vrrp_oper(node)
    for fam in families:
        if oper.get("%s-state" % fam) != role:
            return "%s: %s-state %s, expected %s (%s)" % (
                node.name,
                fam,
                oper.get("%s-state" % fam),
                role,
                oper,
            )
        status = vrrpd_instance(node, fam).get("status")
        if status != role.capitalize():
            return "%s: vrrpd %s status %s, expected %s" % (
                node.name,
                fam,
                status,
                role.capitalize(),
            )
    return None


def vrrpd_status(node, families=FAMILIES):
    "{family: status} of the set's instances in vrrpd, None without a router."
    vr = vrrpd_router(node, services=True) or {}
    return {
        fam: vr.get("v4" if fam == "ipv4" else "v6", {}).get("status")
        for fam in families
    }


def zebra_status(node, families=FAMILIES):
    """{family: state} of the set in zebra's oper state, capitalized as
    vrrpd's status (Master, Backup, Initialize), None without one."""
    oper = vrrp_oper(node)
    return {
        fam: (oper.get("%s-state" % fam) or "").capitalize() or None for fam in families
    }


def sample_roles(tgen, done, count=200, families=FAMILIES, read=vrrpd_status):
    """Samples of the set's status on both gateways, each {gateway:
    {family: status}}, as read() gives it (vrrpd's unless given), taken one
    after the other until done(sample) is true or count samples are taken."""
    samples = []
    for _ in range(count):
        sample = {gw: read(tgen.gears[gw], families) for gw in GATEWAYS}
        samples.append(sample)
        if done(sample):
            break
    return samples


def two_masters(samples, families=FAMILIES):
    """The samples at which both gateways are master of a family and still
    are at the next sample: the hand-over to a preempting node takes one
    advertisement, which two samples one after the other can straddle."""
    both = [
        i
        for i, s in enumerate(samples)
        if any(all(s[gw][fam] == "Master" for gw in GATEWAYS) for fam in families)
    ]
    return [(i, samples[i]) for i in both if i + 1 in both]


def master_of(master, families=FAMILIES):
    "{family: gateway}: master names one gateway for all families or is such a dict."
    if isinstance(master, dict):
        return master
    return {fam: master for fam in families}


FAMILY_DEV = {"ipv4": VRRP_DEV4, "ipv6": VRRP_DEV6}
FAMILY_MAC = {"ipv4": VRRP_MAC4, "ipv6": VRRP_MAC6}
# the set's addresses on the device of each family
FAMILY_ADDRS = {"ipv4": (vip(VNI),), "ipv6": (vip6(VNI), VLL)}


def fault_library(logdir, name, code):
    """The libraries for LD_PRELOAD of a zebra some of whose calls code, the source
    of one named name, answers itself: the sanitizer's own must come first."""
    source = os.path.join(logdir, name + ".c")
    library = os.path.join(logdir, name + ".so")
    with open(source, "w", encoding="ascii") as f:
        f.write(code)
    subprocess.check_call(["cc", "-shared", "-fPIC", "-o", library, source, "-ldl"])
    linked = subprocess.check_output(["ldd", "/usr/lib/frr/zebra"], text=True)
    asan = [line.split()[2] for line in linked.splitlines() if "libasan" in line]
    return ":".join(asan + [library])


def device_addrs(node, dev):
    "{address: prefix length} of dev's addresses in the kernel."
    out = json.loads(node.cmd_raises("ip -j addr show dev %s" % dev))
    return {
        a["local"]: a["prefixlen"]
        for i in out
        for a in i.get("addr_info", [])
        if "local" in a
    }


def check_addresses(node, fam, present, dev=None, addrs=None):
    """The set's addresses of family fam (addrs if given) are on its device
    (dev if given) while present, none of them otherwise: a set's
    addresses are on its devices only while the node serves."""
    dev = dev or FAMILY_DEV[fam]
    have = device_addrs(node, dev)
    for a in addrs or FAMILY_ADDRS[fam]:
        if (a in have) != present:
            return "%s %s: addresses %s, expected %s %s" % (
                node.name,
                dev,
                have,
                a,
                "on it" if present else "not on it",
            )
    return None


def check_master(tgen, master, families=FAMILIES, extra=None):
    """master (a gateway, or {family: gateway}) serves each family of the
    set, the other gateway stands by in it: roles, devices, the set's
    addresses on the master's devices only, and exactly
    the masters' routes of the set's MACs at the spine, static. extra
    ({gateway: {vni: [MAC, ...]}}) names the MACs of further sets a
    gateway advertises."""
    spine = tgen.gears["spine"]
    masters = master_of(master, families)
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        macs = {ROUTED_VNI: [VMAC4_200]}
        for vni, more in (extra or {}).get(gw, {}).items():
            macs.setdefault(vni, []).extend(more)
        for fam, m in masters.items():
            r = check_role(node, "master" if gw == m else "backup", (fam,))
            if r:
                return r
            r = check_protodown(node, FAMILY_DEV[fam], gw != m)
            if r:
                return r
            r = check_delivery(node, FAMILY_MAC[fam], gw == m)
            if r:
                return r
            r = check_addresses(node, fam, gw == m)
            if r:
                return r
            if gw != m:
                r = check_remote_mac(node, FAMILY_MAC[fam], m)
                if r:
                    return r
            if gw == m:
                macs.setdefault(VNI, []).append(FAMILY_MAC[fam])
        r = check_routes(spine, node, macs)
        if r:
            return r
    if "ipv4" in masters:
        return check_type2(
            spine,
            tgen.gears[masters["ipv4"]],
            VNI,
            present=[(VRRP_MAC4, vip(VNI))],
            static=True,
        )
    return check_type2(
        spine,
        tgen.gears[masters["ipv6"]],
        VNI,
        present=[(VRRP_MAC6, vip6(VNI))],
        static=True,
    )


#
# VRRP advertisements on the wire
#


def link_local(node, dev=SVI):
    "The kernel's link-local addresses of dev, in its order."
    out = json.loads(node.cmd_raises("ip -6 -j addr show dev %s scope link" % dev))
    # iproute2 lists the addresses the filter skips as empty entries
    return [a["local"] for i in out for a in i.get("addr_info", []) if "local" in a]


def decode_vrrp(pkt):
    """One VRRP advertisement as a dict (family, src, mac, version, vrid,
    priority, interval in centiseconds, addrs, checksum, payload, time of
    capture in seconds), None for another packet."""
    if IP in pkt and pkt[IP].proto == 112:
        fam, src, size, raw = "ipv4", pkt[IP].src, 4, bytes(pkt[IP].payload)
    elif IPv6 in pkt and pkt[IPv6].nh == 112:
        fam, src, size, raw = "ipv6", pkt[IPv6].src, 16, bytes(pkt[IPv6].payload)
    else:
        return None
    version = raw[0] >> 4
    if version == 3:
        interval = ((raw[4] & 0x0F) << 8) | raw[5]
    else:
        interval = raw[5] * 100
    count = raw[3]
    addrs = []
    for i in range(count):
        a = raw[8 + i * size : 8 + (i + 1) * size]
        addrs.append(
            socket.inet_ntop(socket.AF_INET if fam == "ipv4" else socket.AF_INET6, a)
        )
    return {
        "family": fam,
        "src": src,
        "mac": pkt[Ether].src,
        "version": version,
        "vrid": raw[1],
        "priority": raw[2],
        "interval": interval,
        "addrs": addrs,
        "checksum": int.from_bytes(raw[6:8], "big"),
        "payload": raw[: 8 + count * size],
        "time": float(pkt.time),
    }


def checksum(data):
    "The internet checksum of data (RFC 1071)."
    if len(data) % 2:
        data += b"\0"
    total = sum(int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4_checksums(adv):
    """(without, with) the IPv4 pseudo-header: the checksum an IPv4
    advertisement carries in each reading of RFC 5798 section 5.2.8."""
    body = adv["payload"][:6] + b"\0\0" + adv["payload"][8:]
    pseudo = (
        socket.inet_aton(adv["src"])
        + socket.inet_aton("224.0.0.18")
        + bytes([0, 112])
        + len(body).to_bytes(2, "big")
    )
    return checksum(body), checksum(pseudo + body)


def adver_tx(tgen, family):
    "The advertisements both gateways sent of family, by show vrrp json."
    return sum(
        vrrpd_instance(tgen.gears[gw], family).get("stats", {}).get("adverTx", 0)
        for gw in GATEWAYS
    )


class VrrpCapture:
    """The VRRP advertisements seen on an interface, from now until
    stop(). The capture on h1 sees the bridge domain's flood: the
    advertisements of both gateways."""

    count = 0

    def __init__(self, node, iface):
        VrrpCapture.count += 1
        self.node = node
        self.path = os.path.join(
            get_topogen().logdir, "vrrp-%s-%d.pcap" % (node.name, VrrpCapture.count)
        )
        self.proc = start_capture(
            node, iface, self.path, "ip proto 112 or ip6 proto 112"
        )

    def stop(self):
        "End the capture: its advertisements in the order seen."
        stop_capture(self.node, self.proc, self.path)
        return [a for a in (decode_vrrp(p) for p in rdpcap(self.path)) if a]


def capture_adverts(tgen, families=FAMILIES, count=4, node="h1", iface="h1-eth0"):
    """The advertisements on h1 while the gateways send count more of each
    family of families (by their counters, no fixed wait)."""
    cap = VrrpCapture(tgen.gears[node], iface)
    before = {}

    def sent():
        for fam in families:
            if adver_tx(tgen, fam) < before[fam] + count:
                return "%s: %d advertisements sent since the start" % (
                    fam,
                    adver_tx(tgen, fam) - before[fam],
                )
        return None

    try:
        # counted once the capture is open, not before: opening it takes time
        before.update({fam: adver_tx(tgen, fam) for fam in families})
        expect(sent, count=count * 5 + 10)
    finally:
        adverts = cap.stop()
    return adverts


def senders(adverts, family):
    "{source address: [advertisement, ...]} of family."
    out = {}
    for a in adverts:
        if a["family"] == family:
            out.setdefault(a["src"], []).append(a)
    return out


def unprotected(watch, mac):
    """The times at which the kernel of the watched node, which started not
    serving mac (zebra's filter in, no entry of the bridge), had neither the
    filter nor the bridge's own entry of mac: [] if never. The bridge's row
    of mac counts as the entry while it is local, on whatever port."""
    svi, handle = watch.ifindex[SVI], delivery_handle(mac)
    filt, entry, out = True, False, []
    for ev in watch.events:
        local = watch.entry_in(ev, mac, VNI)
        if ev[1] == "filter" and ev[3] == svi and ev[4] == handle:
            filt = ev[2] == "new"
        elif local is not None:
            entry = local
        else:
            continue
        if not filt and not entry:
            out.append(ev[0])
    return out
