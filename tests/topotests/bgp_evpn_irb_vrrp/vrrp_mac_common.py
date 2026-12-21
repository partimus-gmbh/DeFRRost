# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The devices of a redundancy-mode vrrp set as its virtual MACs lay them out,
and the checks of a set by its layout, for the modules that change the MACs.
"""

import json

from vrrp_common import (
    DELIVERY_PREF,
    GATEWAYS,
    GROUP_ID,
    ROUTED_VNI,
    VLL,
    VMAC4_200,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    bridge_local,
    check_addresses,
    check_protodown,
    check_remote_mac,
    device_addrs,
    ingress_filters,
    set_leaf,
    type2,
    vip,
    vip6,
    vrrp_oper,
    vrrpd_instance,
)

SET_LEAF = "irb/anycast[name=gw]/"
ADMIN_LEAF = SET_LEAF + "vrrp/admin-state"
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


def device_mac(node, dev):
    return json.loads(node.cmd_raises("ip -j link show dev %s" % dev))[0]["address"]


def set_device_mac(node, dev, mac):
    "The MAC of dev changes in place."
    node.cmd_raises("ip link set dev %s address %s" % (dev, mac))


def check_mac_delivery(node, mac, serving):
    """The local delivery of mac on node, whatever the handle of its filter:
    serving the bridge's own entry, else zebra's drop filter once."""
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
