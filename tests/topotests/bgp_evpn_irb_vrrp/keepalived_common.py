# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
keepalived on the gateways of the bgp_evpn_irb_vrrp topology: the
instances of each case, the external-vrrp set that stands for them in
frr-services, and the checks of what keepalived and zebra make of them.

keepalived runs one instance per family with the VRID GROUP_ID (2) on the
SVI vlan100. With use_vmac it makes the vmac itself: ka4 for the IPv4
instance (00:00:5e:00:01:02), ka6 for the IPv6 one (00:00:5e:00:02:02),
both macvlans in mode private. The set's addresses are keepalived's
virtual addresses: 10.0.100.1/32, fe80::1/64 and 2001:db8:100::1/128.

The scenario of the IPv4 address over the IPv6 instance has two forms:
- form P, as keepalived users write it: native_ipv6, no_virtual_ipaddress,
  virtual_ipaddress_excluded { 192.0.2.1/24 }, no use_vmac anywhere. The
  address sits on the master's SVI with the node's own MAC.
- form V: the same with use_vmac on the instance (ka6) and on the address
  (192.0.2.1/24 use_vmac): the address sits on a second vmac vrrp.2 with
  00:00:5e:00:01:02.
"""

import ipaddress
import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.keepalived import Instance, device, devices_with_mac

from vrrp_common import (
    GROUP_ID,
    HOSTS,
    ROOT,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VLL,
    VMAC4_200,
    VNI,
    VRRP_MAC4,
    VRRP_MAC6,
    VrrpCapture,
    check_remote_mac,
    check_routes,
    check_set_state,
    check_type2,
    edit_ok,
    ingress_filters,
    irb_routed,
    irb_vrrp,
    link_local,
    protodown,
    unique_mac,
    vip,
    vip6,
)
from irb_edge_common import (
    bridge_local,
    echo_routers,
    keep_bgp,
    kernel_neigh,
    ping,
    services,
    vpls,
)
from vrrp_mac_common import (
    MAC_M,
    check_mac_delivery,
    check_routed_macs,
    vrrp_range,
)

VRID = GROUP_ID
H4 = ROUTED_HOST["h4"]["ip"]
USERS = ("h1", "h2", "h3")

# the scenario's address and a host address of its subnet per host
SCENARIO = "192.0.2.1"
SCENARIO_HOST = {"h1": "192.0.2.21", "h2": "192.0.2.22", "h3": "192.0.2.23"}
HOST6 = {h: "2001:db8:%d::%d" % (VNI, 20 + i) for i, h in enumerate(USERS, 1)}

VMAC4, VMAC6, VMAC_EXCLUDED = "ka4", "ka6", "vrrp.%d" % VRID

KA_VIP4 = [vip(VNI) + "/32"]
KA_VIP6 = [VLL + "/64", vip6(VNI) + "/128"]


class Case:
    """One way to run the set's VRRP with keepalived.

    instances: Instance keywords per instance ({name: kw}), all on SVI;
    v4, v6: the set's IPv4 address (None: none), whether it has IPv6;
    devs: {MAC: name of keepalived's device with it} (empty without
    use_vmac); carriers: keepalived's further vmacs, which carry none of
    the set's addresses; sync: the instances form one sync group;
    mac4, mac6: the set's MACs (the VRRP MACs unless given)."""

    def __init__(
        self,
        cid,
        instances,
        v4=None,
        v6=False,
        devs=None,
        carriers=(),
        sync=False,
        mac4=VRRP_MAC4,
        mac6=VRRP_MAC6,
    ):
        self.id = cid
        self.instances = instances
        self.v4 = v4
        self.v6 = v6
        self.devs = devs or {}
        self.carriers = carriers
        self.sync = sync
        self.mac4 = mac4
        self.mac6 = mac6

    def __repr__(self):
        return self.id

    @property
    def vmac(self):
        "keepalived makes a device with each of the set's MACs."
        return bool(self.devs)

    @property
    def scenario(self):
        "The IPv4 address over the IPv6 instance."
        return self.v4 == SCENARIO

    def macs(self):
        "The set's MACs, IPv4 first."
        out = []
        if self.v4:
            out.append(self.mac4)
        if self.v6:
            out.append(self.mac6)
        return out

    def addresses(self):
        "{MAC: [address, ...]} of the set."
        out = {}
        if self.v4:
            out[self.mac4] = [self.v4]
        if self.v6:
            out[self.mac6] = [VLL, vip6(VNI)]
        return out

    def keepalived(self, priority, preempt=True):
        "(instances, groups) of a node at priority."
        insts = [
            Instance(
                name=name,
                interface=SVI,
                vrid=VRID,
                priority=priority,
                preempt=preempt,
                **kw
            )
            for name, kw in self.instances.items()
        ]
        groups = {"gw": list(self.instances)} if self.sync else None
        return insts, groups

    def anycast(self):
        "The external-vrrp set gw of frr-services, the MACs of the VRID or MAC_M."
        s = {
            "name": "gw",
            "redundancy-mode": "external-vrrp",
            "auto-mac-id": VRID,
        }
        if self.macs() == [MAC_M]:
            s["mac"] = MAC_M
        if self.v4:
            s["ipv4"] = [self.v4]
        if self.v6:
            s["ipv6"] = {"link-local": VLL, "address": [vip6(VNI)]}
        return s


IPV4 = {"ka4": dict(vips=KA_VIP4, use_vmac=VMAC4)}
IPV6 = {"ka6": dict(vips=KA_VIP6, use_vmac=VMAC6)}
FORM_P = {
    "ka6": dict(
        native_ipv6=True,
        no_virtual_ipaddress=True,
        excluded=["%s/24" % SCENARIO],
    )
}
FORM_V = {
    "ka6": dict(
        native_ipv6=True,
        no_virtual_ipaddress=True,
        excluded=["%s/24 use_vmac" % SCENARIO],
        use_vmac=VMAC6,
    )
}

CASES = {
    c.id: c
    for c in (
        Case("ipv4", IPV4, v4=vip(VNI), devs={VRRP_MAC4: VMAC4}),
        Case("ipv6", IPV6, v6=True, devs={VRRP_MAC6: VMAC6}),
        # the two families move together: a sync group
        Case(
            "dual-stack",
            dict(IPV4, **IPV6),
            v4=vip(VNI),
            v6=True,
            devs={VRRP_MAC4: VMAC4, VRRP_MAC6: VMAC6},
            sync=True,
        ),
        Case(
            "form-v",
            FORM_V,
            v4=SCENARIO,
            devs={VRRP_MAC4: VMAC_EXCLUDED},
            carriers=(VMAC6,),
        ),
        # keepalived's own MAC for a vmac, the same on the vrrp set
        Case(
            "ipv4-mac",
            {"ka4": dict(vips=KA_VIP4, use_vmac=VMAC4, vmac_mac=MAC_M)},
            v4=vip(VNI),
            devs={MAC_M: VMAC4},
            mac4=MAC_M,
        ),
        Case(
            "ipv6-mac",
            {"ka6": dict(vips=KA_VIP6, use_vmac=VMAC6, vmac_mac=MAC_M)},
            v6=True,
            devs={MAC_M: VMAC6},
            mac6=MAC_M,
        ),
        Case(
            "form-v-mac",
            # the excluded address with use_vmac goes on the vmac with the
            # instance's own MAC: one device for both families
            {"ka6": dict(FORM_V["ka6"], vmac_mac=MAC_M)},
            v4=SCENARIO,
            devs={MAC_M: VMAC6},
            mac4=MAC_M,
            mac6=MAC_M,
        ),
        Case("form-p-mac", FORM_P, v4=SCENARIO, mac6=MAC_M),
        Case("ipv4-no-vmac", {"ka4": dict(vips=KA_VIP4)}, v4=vip(VNI)),
        Case("form-p", FORM_P, v4=SCENARIO),
    )
}


def instance_names(case):
    return list(case.instances)


def host_setup(tgen):
    """IPv6 and an address in the scenario's subnet on each host of
    USERS."""
    for h in USERS:
        host = tgen.gears[h]
        dev = "%s-eth0" % h
        host.cmd_raises("sysctl -w net.ipv6.conf.%s.disable_ipv6=0" % dev)
        host.cmd_raises("ip -6 addr add %s/64 dev %s nodad" % (HOST6[h], dev))
        host.cmd_raises("ip addr add %s/24 dev %s" % (SCENARIO_HOST[h], dev))


def configure_set(node, sets):
    """The whole frr-services configuration of a gateway in one commit:
    the unique set on the SVI and sets in VNI 100, the routed bridge
    domain VNI 200."""
    edit_ok(
        node,
        "replace",
        ROOT,
        keep_bgp(
            node,
            services(
                vpls(VNI, irb_vrrp(node.name, sets=sets)),
                vpls(ROUTED_VNI, irb_routed(node.name)),
            ),
        ),
    )


def plain(addresses):
    "Addresses without prefix length and options."
    return [str(ipaddress.ip_interface(a.split()[0]).ip) for a in addresses]


def dev_addresses(dev):
    return plain(dev["addresses"]) if dev else []


#
# checks, each returns None or what is wrong
#


def check_vmac(node, name, holds, addresses):
    """keepalived's vmac name on node as keepalived made it: a macvlan in
    mode private on the SVI, up, not protodown, with the addresses
    (holds) or without them. zebra changes nothing on it."""
    dev = device(node, name)
    if dev is None:
        return "%s: no device %s" % (node.name, name)
    if dev["kind"] != "macvlan" or dev["mode"] != "private" or not dev["up"]:
        return "%s: %s is %s, expected an up macvlan in mode private" % (
            node.name,
            name,
            dev,
        )
    kernel, zebra, reason = protodown(node, name)
    if kernel or zebra == "on":
        return "%s: %s protodown (kernel %s, zebra %s %s)" % (
            node.name,
            name,
            kernel,
            zebra,
            reason,
        )
    have = set(dev_addresses(dev))
    if holds and not set(addresses) <= have:
        return "%s: %s has %s, expected %s on it" % (node.name, name, have, addresses)
    if not holds and set(addresses) & have:
        return "%s: %s has %s, expected none of %s" % (
            node.name,
            name,
            have,
            addresses,
        )
    return None


def check_serving(tgen, case, holder, standbys):
    """holder serves the set, each node of standbys stands by with
    keepalived's vmac (it runs as backup): set states, the delivery of
    each MAC (holder the bridge's entry, a standby zebra's drop filter and
    the holder's route as a remote MAC), keepalived's devices, and exactly
    the holder's routes of the set's MACs at the spine."""
    spine = tgen.gears["spine"]
    addrs = case.addresses()
    for gw in [holder] + list(standbys):
        node = tgen.gears[gw]
        serving = gw == holder
        r = check_set_state(
            node, VNI, "advertised" if serving else "standby", "anycast", "gw"
        )
        if r:
            return r
        for mac in case.macs():
            r = check_mac_delivery(node, mac, serving)
            if r:
                return r
            if not serving:
                r = check_remote_mac(node, mac, holder)
                if r:
                    return r
            r = check_vmac(node, case.devs[mac], serving, addrs[mac])
            if r:
                return r
        for name in case.carriers:
            r = check_vmac(node, name, False, plain(KA_VIP4 + KA_VIP6) + [SCENARIO])
            if r:
                return r
        macs = case.macs() if serving else []
        r = check_routes(spine, node, {VNI: vrrp_range(macs), ROUTED_VNI: [VMAC4_200]})
        r = r or check_routed_macs(spine, node, macs)
        if r:
            return r
    present = [(mac, a) for mac, al in addrs.items() for a in al if a != VLL]
    return check_type2(spine, tgen.gears[holder], VNI, present=present, static=True)


def check_stopped(node, case, holder):
    """keepalived on node is stopped: it removed its vmacs, so no device of
    node has a MAC of the set, the set reads no-device, zebra has no
    filter and the bridge no entry of its own for the MACs, and node has
    the holder's route for each MAC."""
    r = check_set_state(node, VNI, "no-device", "anycast", "gw")
    if r:
        return r
    for mac in case.macs():
        devs = devices_with_mac(node, mac)
        if devs:
            return "%s: devices %s still have %s" % (node.name, devs, mac)
        filters = [f for f in ingress_filters(node) if f[3] == mac]
        local = bridge_local(node, mac, VNI)
        if filters or local:
            return "%s %s: filters %s, entries %s, expected none" % (
                node.name,
                mac,
                filters,
                local,
            )
        r = check_remote_mac(node, mac, holder)
        if r:
            return r
    return None


def check_never_serves(tgen, case, master):
    """Without use_vmac no device of either gateway has a MAC of the set:
    the set reads no-device on both, zebra installs no filter and the
    bridge has no entry of its own for the MACs, nothing of the set is
    advertised. The address is on master's SVI."""
    spine = tgen.gears["spine"]
    for gw in ("gw1", "gw2"):
        node = tgen.gears[gw]
        r = check_set_state(node, VNI, "no-device", "anycast", "gw")
        if r:
            return r
        for mac in case.macs():
            devs = devices_with_mac(node, mac)
            filters = [f for f in ingress_filters(node) if f[3] == mac]
            local = bridge_local(node, mac, VNI)
            if devs or filters or local:
                return "%s %s: devices %s, filters %s, entries %s, expected none" % (
                    gw,
                    mac,
                    devs,
                    filters,
                    local,
                )
        r = check_routes(spine, node, {ROUTED_VNI: [VMAC4_200]})
        if r:
            return r
        svi = device(node, SVI)
        held = case.v4 in dev_addresses(svi)
        if held != (gw == master):
            return "%s: %s on %s: %s, expected on %s's only" % (
                gw,
                case.v4,
                SVI,
                svi["addresses"],
                master,
            )
    return None


def check_hosts(tgen, case, master, vmac=None):
    """Each host of USERS reaches each address of the set and resolves it
    to the MAC master holds it with: the set's MAC when master has a
    device with it (vmac, by default whether the case uses use_vmac),
    else master's own MAC."""
    if vmac is None:
        vmac = case.vmac
    for mac, addrs in case.addresses().items():
        for h in USERS:
            host = tgen.gears[h]
            for a in addrs:
                if a == VLL:
                    continue
                r = ping(host, a)
                if r:
                    return "%s -> %s: %s" % (h, a, r)
                n = kernel_neigh(host, "%s-eth0" % h, a)
                want = mac if vmac else unique_mac(master, VNI)
                if not n or n.get("lladdr") != want:
                    return "%s: %s is %s, expected %s" % (h, a, n, want)
    return None


def forget_neighbors(tgen):
    for h in USERS:
        tgen.gears[h].cmd("ip neigh flush dev %s-eth0" % h)


def check_routed_by(tgen, case, master):
    """Each host's requests to h4 through the set's IPv4 address are routed
    by master only (a request carries the MAC of the SVI that routed it).
    Nothing without an IPv4 address in the set: the routed bridge domain
    has no IPv6."""
    if not case.v4:
        return None
    other = "gw2" if master == "gw1" else "gw1"
    for h in USERS:
        r = ping(tgen.gears[h], H4)
        if r:
            return "%s -> %s: %s" % (h, H4, r)
        got = echo_routers(tgen, h, H4, "h4")
        if got.get(unique_mac(other, ROUTED_VNI)) or not got.get(
            unique_mac(master, ROUTED_VNI)
        ):
            return "%s: requests to h4 routed by %s, expected %s only" % (
                h,
                got,
                master,
            )
    return None


def route_via(tgen, case, add=True):
    """The hosts' route to h4 through the set's IPv4 address: their default
    route goes through 10.0.100.1, the scenario's address needs one. Its
    source is the host's address in 10.0.100.0/24: only the master has a
    route to the scenario's subnet, and h4's reply may come back through
    either gateway."""
    if case.v4 != SCENARIO:
        return
    for h in USERS:
        if add:
            tgen.gears[h].cmd_raises(
                "ip route replace %s/32 via %s src %s" % (H4, SCENARIO, HOSTS[h]["ip"])
            )
        else:
            tgen.gears[h].cmd("ip route del %s/32" % H4)


def wire(tgen, speaker, count=3):
    """The VRRP advertisements h1 sees (the bridge domain's flood) while
    keepalived speaker sends count more of each instance."""
    names = [i.name for i in speaker.instances]
    before = speaker.stats()
    cap = VrrpCapture(tgen.gears["h1"], "h1-eth0")
    try:
        speaker.wait(
            lambda: all(
                speaker.stats()[n]["Sent Advertisements"]
                >= before[n]["Sent Advertisements"] + count
                for n in names
            ),
            30,
            "%d advertisements" % count,
        )
    finally:
        adverts = cap.stop()
    return adverts


def check_received(speaker, before, count=2):
    """keepalived speaker received count more advertisements on each of its
    instances since the stats before, and stays BACKUP."""
    now = speaker.stats()
    for name in before:
        got = (
            now[name]["Received Advertisements"]
            - before[name]["Received Advertisements"]
        )
        if got < count:
            return "%s %s: %d advertisements received, expected %d" % (
                speaker,
                name,
                got,
                count,
            )
        state = speaker.state(name)
        if state != "BACKUP":
            return "%s %s: %s, expected BACKUP" % (speaker, name, state)
    return None


def link_local_of(node):
    "The SVI's link-locals."
    return link_local(node, SVI)
