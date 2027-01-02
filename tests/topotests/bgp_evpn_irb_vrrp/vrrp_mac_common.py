# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The devices of a redundancy-mode vrrp set as its virtual MACs lay them out,
and the checks of a set by its layout, for the modules that change the MACs.
"""

import json
import os

from scapy.all import rdpcap
from scapy.layers.inet6 import ICMPv6ND_NA
from scapy.layers.l2 import ARP, Ether

from irb_edge_common import keep_bgp, services, vpls
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import get_topogen
from vrrp_common import (
    DELIVERY_PREF,
    GATEWAYS,
    GROUP_ID,
    ROOT,
    ROUTED_VNI,
    SVI,
    VLL,
    VMAC4_200,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MODE,
    add_macvlan,
    bridge_local,
    check_addresses,
    check_delivery,
    check_protodown,
    check_remote_mac,
    device_addrs,
    edit_ok,
    ingress_filters,
    irb_routed,
    irb_vrrp,
    set_leaf,
    type2,
    vip,
    vip6,
    vrrp_oper,
    vrrp_set,
    vrrpd_instance,
)

SET_LEAF = "irb/anycast[name=gw]/"
ADMIN_LEAF = SET_LEAF + "vrrp/admin-state"
# MACs outside of the VRRP range, for a set's settings
MAC_M = "02:aa:00:00:01:01"
MAC_N = "02:aa:00:00:01:02"
CUSTOM_MACS = (MAC_M, MAC_N)
# the addresses of the set, per family
ADDRS = {"ipv4": (vip(VNI),), "ipv6": (vip6(VNI), VLL)}


def group_mac(family, vrid=GROUP_ID):
    "The virtual router MAC of RFC 9568 section 7.3."
    return "00:00:5e:00:0%d:%02x" % (1 if family == "ipv4" else 2, vrid)


class Layout:
    """The MACs of a set and the devices with them: mac4 of the IPv4
    addresses, mac6 of the IPv6 ones, families the ones the set has addresses
    of. over6: the IPv6 instance elects for the IPv4 addresses too, a set
    without IPv6 addresses then has the device of mac6 as the carrier of its
    advertisements. mac4 equal to mac6 is one device, the IPv6 one."""

    def __init__(
        self,
        mac4=None,
        mac6=None,
        families=("ipv4", "ipv6"),
        over6=False,
        vrid=GROUP_ID,
        dev4=VRRP_DEV4,
        dev6=VRRP_DEV6,
    ):
        self.mac = {
            "ipv4": mac4 or group_mac("ipv4", vrid),
            "ipv6": mac6 or group_mac("ipv6", vrid),
        }
        self.families = tuple(families)
        self.over6 = over6
        self.vrid = vrid
        self.dev = {"ipv4": dev4, "ipv6": dev6}
        if self.shared():
            self.dev["ipv4"] = dev6

    def shared(self):
        return self.over6 and self.mac["ipv4"] == self.mac["ipv6"]

    def elects(self, family):
        "The family of the instance that elects for the addresses of family."
        return "ipv6" if self.over6 else family

    def devices(self):
        "{device: MAC} of every device of the set, the carrier too."
        fams = set(self.families) | ({"ipv6"} if self.over6 else set())
        return {self.dev[f]: self.mac[f] for f in sorted(fams)}

    def macs(self):
        "The MACs the set has addresses with."
        return {self.mac[f] for f in self.families}


class Setting:
    """The MAC leaves of the set (mac, vrrp/ipv4/mac, vrrp/ipv6/mac, None:
    unset) with the layout they give it."""

    def __init__(self, lay, mac=None, mac4=None, mac6=None):
        self.lay = lay
        self.mac = mac
        self.mac4 = mac4
        self.mac6 = mac6

    def set(self, priority, **vrrp):
        "The set gw with these leaves at priority, vrrp more leaves of vrrp."
        ipv4 = {"advertisement-family": "ipv6"} if self.lay.over6 else {}
        if self.mac4:
            ipv4["mac"] = self.mac4
        opts = {"group-id": self.lay.vrid, "priority": priority}
        if ipv4:
            opts["ipv4"] = ipv4
        if self.mac6:
            opts["ipv6"] = {"mac": self.mac6}
        opts.update(vrrp)
        return vrrp_set(
            opts,
            v4="ipv4" in self.lay.families,
            v6="ipv6" in self.lay.families,
            **({"mac": self.mac} if self.mac else {})
        )


def configure(tgen, gw, sets, **irb):
    "The whole services configuration of gw in one commit: sets, irb's leaves."
    node = tgen.gears[gw]
    data = dict(irb_vrrp(gw, sets=sets), **irb)
    edit_ok(
        node,
        "replace",
        ROOT,
        keep_bgp(node, services(vpls(VNI, data), vpls(ROUTED_VNI, irb_routed(gw)))),
    )


def make_devices(node, lay):
    "The macvlans of lay on the SVI, without addresses: a serving node's zebra adds them."
    for dev, mac in lay.devices().items():
        add_macvlan(node, dev, SVI, mac, mode=VRRP_MODE)


def drop_devices(node, devs):
    for dev in devs:
        node.cmd_raises("ip link del dev %s" % dev)


class NeighCapture:
    "ARP and neighbor advertisements seen on an interface, until stop()."

    count = 0

    def __init__(self, node, iface):
        NeighCapture.count += 1
        self.node = node
        self.path = os.path.join(
            get_topogen().logdir, "neigh-%s-%d.pcap" % (node.name, NeighCapture.count)
        )
        self.proc = start_capture(node, iface, self.path, "arp or icmp6")

    def stop(self):
        """(ARP, NA): [(Ethernet source, sender MAC, sender address)] of the
        ARP packets, [(Ethernet source, target)] of the neighbor
        advertisements."""
        stop_capture(self.node, self.proc, self.path)
        arps, nas = [], []
        for p in rdpcap(self.path):
            if ARP in p:
                arps.append((p[Ether].src, p[ARP].hwsrc, p[ARP].psrc))
            elif ICMPv6ND_NA in p:
                nas.append((p[Ether].src, p[ICMPv6ND_NA].tgt))
        return arps, nas


def device_mac(node, dev):
    return json.loads(node.cmd_raises("ip -j link show dev %s" % dev))[0]["address"]


def set_device_mac(node, dev, mac):
    "The MAC of dev changes in place."
    node.cmd_raises("ip link set dev %s address %s" % (dev, mac))


def check_mac_delivery(node, mac, serving):
    """The local delivery of mac on node: serving the bridge's own entry, else
    zebra's drop filter once, at the handle of a VRRP MAC or at whatever
    handle was free for another one."""
    if mac.startswith("00:00:5e:00:0"):
        return check_delivery(node, mac, serving)
    filters = [f for f in ingress_filters(node) if f[3] == mac]
    local = bridge_local(node, mac, VNI)
    if serving:
        ok = local and not filters
    else:
        ok = not local and [(f[0], f[1], f[4]) for f in filters] == [
            (DELIVERY_PREF, "all", 1)
        ]
    if ok:
        return None
    return "%s %s: %s, but local entry %s, filters %s" % (
        node.name,
        mac,
        "serving" if serving else "not serving",
        local,
        filters,
    )


def set_routes(dut, gw):
    """{(MAC, address)} of gw's type-2 routes in the set's bridge domain
    that have an address of the set or a VRRP MAC."""
    addrs = ADDRS["ipv4"] + ADDRS["ipv6"]
    return {
        (k[0], k[1])
        for k in (type2(dut, gw, VNI) or {})
        if k[1] in addrs or k[0].startswith("00:00:5e:")
    }


def check_set_routes(tgen, gw, want, duts=("spine",)):
    """gw advertises addresses of the set and VRRP MACs with exactly the
    MACs want, each address of the set with the MAC of its family."""
    for dut in duts:
        got = set_routes(tgen.gears[dut], tgen.gears[gw])
        if {m for m, _ in got} != set(want):
            return "%s at %s: %s, expected the MACs %s" % (gw, dut, got, sorted(want))
    return None


def check_routed_macs(dut, gw, macs):
    """dut has routes in the set's bridge domain of gw for exactly macs of the
    MACs outside of the VRRP range that CUSTOM_MACS names."""
    got = {k[0] for k in (type2(dut, gw, VNI) or {})} & set(CUSTOM_MACS)
    want = set(macs) & set(CUSTOM_MACS)
    if got != want:
        return "%s: routes of %s, expected %s" % (gw.name, got, want)
    return None


def vrrp_range(macs):
    "Those of macs that are VRRP MACs."
    return [m for m in macs if m.startswith("00:00:5e:00:0")]


def check_node(node, lay, role):
    """The set on node with the layout lay has role (master, backup,
    initialize): zebra's and vrrpd's state of each family, the devices up
    with the set's addresses and delivered on the master, protodown,
    without addresses and dropped elsewhere. An address-less carrier has no
    delivery."""
    oper = vrrp_oper(node)
    for fam in ("ipv4", "ipv6"):
        want = role if fam in lay.families else None
        if oper.get("%s-state" % fam) != want:
            return "%s: %s-state %s, expected %s (%s)" % (
                node.name,
                fam,
                oper.get("%s-state" % fam),
                want,
                oper,
            )
        if role == "initialize" or want is None:
            continue
        inst = vrrpd_instance(node, lay.elects(fam), vrid=lay.vrid)
        if inst.get("status") != role.capitalize():
            return "%s: vrrpd's instance of %s at %d is %s, expected %s" % (
                node.name,
                fam,
                lay.vrid,
                inst.get("status"),
                role,
            )
        if vrrpd_instance(node, fam, vrid=lay.vrid).get("vmac") != lay.mac[fam]:
            return "%s: vrrpd's vmac of %s is %s, expected %s" % (
                node.name,
                fam,
                vrrpd_instance(node, fam, vrid=lay.vrid).get("vmac"),
                lay.mac[fam],
            )
    for dev in lay.devices():
        r = check_protodown(node, dev, role != "master")
        if r:
            return r
    for fam in lay.families:
        r = check_addresses(node, fam, role == "master", lay.dev[fam], ADDRS[fam])
        r = r or check_mac_delivery(node, lay.mac[fam], role == "master")
        if r:
            return r
    for fam in lay.families:
        other = "ipv6" if fam == "ipv4" else "ipv4"
        if lay.shared() or lay.dev[other] not in lay.devices():
            continue
        wrong = set(ADDRS[fam]) & set(device_addrs(node, lay.dev[other]))
        if wrong:
            return "%s %s: has %s of the other family" % (
                node.name,
                lay.dev[other],
                wrong,
            )
    return None


def check_set(tgen, master, lay, other="backup", other_lay=None):
    """master serves the set with the layout lay, the other gateway is in
    role other with other_lay (lay unless given). The spine has exactly the
    master's routes of the set, the backup the master's MACs as remote."""
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        mine = lay if gw == master else other_lay or lay
        r = check_node(node, mine, "master" if gw == master else other)
        r = r or check_set_routes(tgen, gw, lay.macs() if gw == master else ())
        if r:
            return r
        if gw != master and other == "backup" and mine is lay:
            for mac in sorted(lay.macs()):
                r = check_remote_mac(node, mac, master)
                if r:
                    return r
    routed = {k[0] for k in type2(tgen.gears["spine"], tgen.gears[master], ROUTED_VNI)}
    if VMAC4_200 not in routed:
        return "%s: the routed bridge domain lacks %s" % (master, VMAC4_200)
    return None


def set_admin(node, value):
    set_leaf(node, VNI, ADMIN_LEAF, value)


def arp_replies(host, ip):
    "The Ethernet sources of the ARP replies host gets to one resolution of ip."
    dev = "%s-eth0" % host.name
    host.cmd("ip neigh flush dev %s" % dev)
    cap = NeighCapture(host, dev)
    host.cmd("ping -c 1 -w 1 %s" % ip)
    arps, _ = cap.stop()
    return [src for src, _, psrc in arps if psrc == ip]
