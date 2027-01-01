# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The network of the suites about VRRP on interfaces: the routers r1 and r2 and the host
h1 on six links, each another kind of interface at the routers. Nobody makes a macvlan
here. The interfaces of the routers answer ARP for their own addresses alone, as the
manual asks the operator to set it.

- plain:   rN-eth0, 10.0.2.0/24 and 2001:db8:2::/64.
- bare:    rN-eth1, link-local addresses alone. The host is in 10.0.7.0/24.
- blue:    rN-eth2 in the VRF blue, 10.0.3.0/24 and 2001:db8:3::/64.
- vlan200: the SVI vlan200 of the VLAN-aware bridge br0 with the port rN-eth3, the
  host has the VLAN tagged. 10.0.200.0/24 and 2001:db8:200::/64.
- tag300:  the VLAN interface tag300 on rN-eth4, without a bridge, the host has the VLAN
  tagged. 10.0.30.0/24 and 2001:db8:30::/64.
- bond0:   the bond bond0 with the member rN-eth5. 10.0.40.0/24 and 2001:db8:40::/64.
"""

import functools
import json
import os
from collections import namedtuple

from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
ROUTERS = ("r1", "r2")

# number: of the group. own4, own6: the network of the routers' own addresses, None:
# they have none. vip4, vip6: the virtual address with its length
Link = namedtuple("Link", "number eth own4 vip4 own6 vip6 vrf")
LINKS = {
    "plain": Link(
        5, 0, "10.0.2.", "10.0.2.1/24", "2001:db8:2::", "2001:db8:2::1/64", None
    ),
    "bare": Link(7, 1, None, "10.0.7.1/24", None, None, None),
    "blue": Link(
        5, 2, "10.0.3.", "10.0.3.1/24", "2001:db8:3::", "2001:db8:3::1/64", "blue"
    ),
    "vlan200": Link(
        10,
        3,
        "10.0.200.",
        "10.0.200.1/24",
        "2001:db8:200::",
        "2001:db8:200::1/64",
        None,
    ),
    "tag300": Link(
        11, 4, "10.0.30.", "10.0.30.1/24", "2001:db8:30::", "2001:db8:30::1/64", None
    ),
    "bond0": Link(
        12, 5, "10.0.40.", "10.0.40.1/24", "2001:db8:40::", "2001:db8:40::1/64", None
    ),
}
# what the last octet of a node's own addresses is: the virtual ones end with 1
OWN = {"r1": 2, "r2": 3, "h1": 100}


def build_topo(tgen):
    for name in ROUTERS + ("h1",):
        tgen.add_router(name)
    for link in LINKS:
        switch = tgen.add_switch("s%d" % (LINKS[link].eth + 1))
        for name in ROUTERS + ("h1",):
            switch.add_link(tgen.gears[name])


def device(node, link):
    "The interface of node on the link."
    if link in ("vlan200", "tag300") or (link == "bond0" and node.name in ROUTERS):
        return link
    return "%s-eth%d" % (node.name, LINKS[link].eth)


def plain_ip(address):
    return address.split("/")[0]


def _vlan_link(node):
    port = "%s-eth%d" % (node.name, LINKS["vlan200"].eth)
    if node.name not in ROUTERS:
        node.cmd_raises("ip link add link %s name vlan200 type vlan id 200" % port)
        return
    node.cmd_raises("ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0")
    node.cmd_raises("ip link set %s master br0" % port)
    node.cmd_raises("bridge vlan add vid 200 dev %s" % port)
    node.cmd_raises("bridge vlan add vid 200 dev br0 self")
    node.cmd_raises("ip link set br0 up")
    node.cmd_raises("ip link add link br0 name vlan200 type vlan id 200")


def tagged_link(node):
    port = "%s-eth%d" % (node.name, LINKS["tag300"].eth)
    node.cmd_raises("ip link add link %s name tag300 type vlan id 300" % port)


def bond_link(node):
    if node.name not in ROUTERS:
        return
    port = "%s-eth%d" % (node.name, LINKS["bond0"].eth)
    node.cmd_raises("ip link add bond0 type bond mode active-backup miimon 100")
    node.cmd_raises("ip link set %s down" % port)
    node.cmd_raises("ip link set %s master bond0" % port)


def quiet(node, dev, value=1):
    "arp_ignore of the device. 1: it answers ARP for its own addresses alone."
    node.cmd_raises("sysctl -qw net.ipv4.conf.%s.arp_ignore=%d" % (dev, value))


def _addresses(node, link):
    spec, dev = LINKS[link], device(node, link)
    if node.name in ROUTERS:
        quiet(node, dev)
    if spec.vrf and node.name in ROUTERS:
        node.cmd_raises("ip link add %s type vrf table 10" % spec.vrf)
        node.cmd_raises("ip link set %s up" % spec.vrf)
        node.cmd_raises("ip link set %s master %s" % (dev, spec.vrf))
    node.cmd_raises("ip link set %s up" % dev)
    # the host has an address in the subnet of the virtual one on every link
    own4 = spec.own4 or (node.name not in ROUTERS and spec.vip4.rsplit(".", 1)[0] + ".")
    if own4:
        node.cmd_raises("ip addr add %s%d/24 dev %s" % (own4, OWN[node.name], dev))
    if spec.own6:
        node.cmd_raises(
            "ip addr add %s%d/64 dev %s nodad" % (spec.own6, OWN[node.name], dev)
        )


def start(mod, prepare=None, conf=CWD, daemons=("vrrpd",)):
    """The network with FRR on both routers and no group. prepare(node) adds to the network
    of a router in front of FRR, conf is the directory with the frr.conf of each."""
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name in ROUTERS + ("h1",):
        node = tgen.gears[name]
        node.cmd_raises("sysctl -w net.ipv6.conf.all.disable_ipv6=0")
        _vlan_link(node)
        tagged_link(node)
        bond_link(node)
        for link in LINKS:
            _addresses(node, link)
    for name in ROUTERS:
        node = tgen.gears[name]
        if prepare:
            prepare(node)
        node.load_frr_config(
            os.path.join(conf, name, "frr.conf"), extra_daemons=list(daemons)
        )
        # the addresses are the network's, frr.conf has none
        node.net.skip_remove_ips = True
        node.start()
    for name in ROUTERS:
        for link in LINKS:
            expect(_no_link_local, tgen.gears[name], link)
    return tgen


def _no_link_local(node, link):
    dev = device(node, link)
    out = json.loads(node.cmd_raises("ip -j -6 addr show dev %s scope link" % dev))
    for entry in out:
        for addr in entry.get("addr_info", []):
            if addr.get("local") and not addr.get("tentative"):
                return None
    return "%s has no link-local address on %s: %s" % (node.name, dev, out)


def expect(fn, *args, count=30, **kwargs):
    "Until fn returns None: it returns what is still wrong."
    _, result = topotest.run_and_expect(
        functools.partial(fn, *args, **kwargs), None, count=count, wait=1
    )
    assert result is None, result


def station(host, link, address):
    """The MAC that the host finds behind the address, None: nobody answers for it, or
    the one who does lets no ping through."""
    dev = device(host, link)
    host.cmd("ip neigh flush dev %s" % dev)
    if "1 received" not in host.cmd("ping -c 1 -W 1 -I %s %s" % (dev, address)):
        return None
    out = host.cmd_raises("ip -j neigh show %s dev %s" % (address, dev))
    for entry in json.loads(out):
        if entry.get("lladdr"):
            return entry["lladdr"]
    return None


def is_not_behind(host, link, address, mac):
    found = station(host, link, address)
    if found == mac:
        return None
    return "h1 finds %s on %s behind %s, expected %s" % (address, link, found, mac)


def macvlans(node):
    "The macvlans of the node: {name: {parent, mac, up, vrf, addresses}}."
    found = {}
    for entry in json.loads(node.cmd_raises("ip -j -d addr show")):
        if entry.get("linkinfo", {}).get("info_kind") != "macvlan":
            continue
        found[entry["ifname"]] = {
            "parent": entry.get("link"),
            "mac": entry["address"],
            "up": "LOWER_UP" in entry["flags"],
            "vrf": entry.get("master"),
            "addresses": sorted(
                "%s/%d" % (a["local"], a["prefixlen"]) for a in entry["addr_info"]
            ),
        }
    return found
