# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two leaves with the same gateway in one bridge domain, and a host behind a bond
that is active on the link to one of them.

      +---- h1 ----+        bond0, active-backup: 02:00:00:00:00:21,
      |            |        10.1.1.21 and 2001:db8:1::21
     pe1 -------- pe2       svi100 with the gateway 10.1.1.1 and 2001:db8:1::1,
                            VNI 100

A move is a change of the bond's active link. The bond itself sends nothing
then, so the leaves hear what a case lets the host say and no more.
"""

import json
import os
from functools import partial

from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen
from lib.topotest import expect_within, run_and_expect

CWD = os.path.dirname(os.path.realpath(__file__))

MAC = "02:00:00:00:00:21"
GATEWAY_MAC = "00:00:5e:00:01:01"
HOST = {"ipv4": "10.1.1.21", "ipv6": "2001:db8:1::21"}
GATEWAY = {"ipv4": "10.1.1.1", "ipv6": "2001:db8:1::1"}
ASKS = {"ipv4": "arp", "ipv6": "solicit"}
VTEP = {"pe1": "10.100.0.1", "pe2": "10.100.0.2"}
LINK = {"pe1": "h1-m1", "pe2": "h1-m2"}
SVI = "svi100"
ESI = "03:44:38:39:ff:ff:01:00:00:01"

# What a move may take: the kernel asks a host at most three times, a second apart
SOON = 10


def other(leaf):
    return "pe2" if leaf == "pe1" else "pe1"


def build_topo(tgen):
    for name in ("pe1", "pe2", "h1"):
        tgen.add_router(name)
    tgen.add_link(tgen.gears["pe1"], tgen.gears["pe2"], "pe1-eth0", "pe2-eth0")
    for leaf, link in LINK.items():
        tgen.add_link(tgen.gears[leaf], tgen.gears["h1"], leaf + "-eth1", link)


def bond_options(lacp):
    if lacp:
        return "mode 802.3ad miimon 100 lacp_rate fast"
    return "mode active-backup miimon 100 num_grat_arp 0 resend_igmp 0"


def single_device(leaf, port):
    "A bridge that filters, with one VXLAN device for all VNIs: a segment needs that."
    return [
        "ip link add br0 type bridge stp_state 0 vlan_filtering 1",
        "bridge vlan add vid 10 dev br0 self",
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % VTEP[leaf],
        "ip link set vxlan0 master br0",
        "bridge link set dev vxlan0 vlan_tunnel on neigh_suppress on learning off",
        "bridge vlan del vid 1 dev vxlan0",
        "bridge vlan add dev vxlan0 vid 10",
        "bridge vlan add dev vxlan0 vid 10 tunnel_info id 100",
        "ip link set %s master br0" % port,
        "bridge vlan del vid 1 dev %s" % port,
        "bridge vlan add vid 10 pvid untagged dev %s" % port,
        "ip link set br0 up",
        "ip link set vxlan0 up",
        "ip link add link br0 name %s type vlan id 10" % SVI,
    ]


def leaf_dataplane(tgen, leaf, bond, lacp, svd):
    net, port = tgen.net[leaf], leaf + "-eth1"
    if bond:
        net.cmd_raises("ip link set %s down" % port)
        net.cmd_raises(
            "ip link add es1 address 02:00:00:00:0e:01 type bond %s"
            % bond_options(lacp)
        )
        if lacp:
            # the host sees one partner
            net.cmd_raises(
                "ip link set es1 type bond ad_actor_system 02:00:00:00:0e:01"
            )
        net.cmd_raises("ip link set %s master es1" % port)
        net.cmd_raises("ip link set es1 up")
        port = "es1"
    if svd:
        cmds = single_device(leaf, port)
    else:
        cmds = [
            "ip link add %s type bridge stp_state 0" % SVI,
            "ip link add vxlan100 type vxlan id 100 dstport 4789 local %s nolearning"
            % VTEP[leaf],
            "ip link set vxlan100 master %s" % SVI,
            "bridge link set dev vxlan100 neigh_suppress on learning off",
            "ip link set %s master %s" % (port, SVI),
            "ip link set vxlan100 up",
        ]
    for cmd in cmds + [
        "ip link set %s address %s" % (SVI, GATEWAY_MAC),
        "ip addr add %s/24 dev %s" % (GATEWAY["ipv4"], SVI),
        "ip addr add %s/64 dev %s nodad" % (GATEWAY["ipv6"], SVI),
        "ip link set %s up" % SVI,
    ]:
        net.cmd_raises(cmd)


def host_dataplane(tgen, lacp):
    net = tgen.net["h1"]
    # no link-local address: the host would solicit its own
    net.cmd_raises(
        "sysctl -qw net.ipv6.conf.default.addr_gen_mode=1 "
        "net.ipv6.conf.default.disable_ipv6=0"
    )
    for link in LINK.values():
        net.cmd_raises("ip link set %s down" % link)
    net.cmd_raises("ip link add bond0 type bond %s" % bond_options(lacp))
    net.cmd_raises("ip link set bond0 address %s" % MAC)
    for link in LINK.values():
        net.cmd_raises("ip link set %s master bond0" % link)
    net.cmd_raises("ip link set bond0 up")
    for family in HOST:
        add_address(family)


def add_address(family):
    "The host has the address, and answers who asks for it."
    size = "24" if family == "ipv4" else "64 nodad"
    get_topogen().net["h1"].cmd_raises(
        "ip addr add %s/%s dev bond0" % (HOST[family], size)
    )


def start(mod, bonds=(), lacp=False):
    """The leaves in bonds have the host's link in a bond. With lacp the host uses
    both links, and there are no moves."""
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for leaf in VTEP:
        leaf_dataplane(tgen, leaf, leaf in bonds, lacp, bool(bonds))
    host_dataplane(tgen, lacp)
    for leaf in VTEP:
        tgen.gears[leaf].load_frr_config(
            os.path.join(CWD, leaf, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    return tgen


def on_segment(leaf):
    "The leaf's bond is a port of the segment."
    segment = {
        "name": "es1",
        "esi": ESI,
        "interface": "es1",
    }
    edit_ok(
        get_topogen().gears[leaf],
        "merge",
        "/frr-services:services/ethernet-segment[name='es1']",
        {"frr-services:ethernet-segment": [segment]},
    )


def move(leaf):
    "The host is behind this leaf now, and has not said a word."
    get_topogen().net["h1"].cmd_raises(
        "echo %s > /sys/class/net/bond0/bonding/active_slave" % LINK[leaf]
    )


def speak(family, what=None):
    "One request for the gateway, or what else the host says."
    get_topogen().net["h1"].cmd_raises(
        "python3 %s/speak.py bond0 %s %s %s %s"
        % (CWD, MAC, what or ASKS[family], HOST[family], GATEWAY[family])
    )


def kernel_row(leaf, ip):
    "The leaf's row of the address. None without one, or with nobody at it."
    out = get_topogen().net[leaf].cmd("ip -j neigh show %s dev %s" % (ip, SVI))
    for row in json.loads(out or "[]"):
        if row.get("lladdr"):
            return row
    return None


def zebra_neighbor(leaf, ip):
    out = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show evpn arp-cache vni 100 json", isjson=True)
    )
    return (out or {}).get(ip)


def zebra_mac(leaf):
    out = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show evpn mac vni 100 mac %s json" % MAC, isjson=True)
    )
    return (out or {}).get(MAC, {})


def check_mac(leaf):
    "None if the leaf has the host's MAC at its port."
    mac = zebra_mac(leaf)
    return None if mac.get("type") == "local" else "%s: %s" % (leaf, mac or "no MAC")


def check_behind(leaf, family):
    """
    None if the host is behind this leaf for both: the leaf has the address as
    a host's own, announced, and the other one has the route to it.
    """
    ip, peer = HOST[family], other(leaf)
    here, there = zebra_neighbor(leaf, ip) or {}, zebra_neighbor(peer, ip) or {}
    row, far = kernel_row(leaf, ip), kernel_row(peer, ip)
    if here.get("type") != "local" or here.get("state") != "active":
        return "%s has %s, its kernel %s" % (leaf, here or "no neighbor", row)
    if not row or row["lladdr"] != MAC or "extern_learn" in row:
        return "%s: the kernel has %s" % (leaf, row)
    if there.get("type") != "remote" or (
        there.get("remoteVtep") != VTEP[leaf] and there.get("remoteEs") != ESI
    ):
        return "%s has %s" % (peer, there or "no neighbor")
    if not far or far["lladdr"] != MAC or "extern_learn" not in far:
        return "%s: the kernel has %s" % (peer, far)
    return None


def check_nobody(leaf, family):
    """None if no leaf announces the address, and this one, where the MAC is, has
    neither the address nor a row. The other one can still have the row of the host
    that it had."""
    ip = HOST[family]
    found = zebra_neighbor(leaf, ip) or kernel_row(leaf, ip)
    if found:
        return "%s has %s" % (leaf, found)
    there = zebra_neighbor(other(leaf), ip) or {}
    return there if there.get("state") == "active" else None


def announced(leaf, family):
    "bgpd of the leaf has a route of its own for the address."
    routes = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show bgp l2vpn evpn route type macip json", isjson=True)
    )
    return any(
        "[%s]" % HOST[family] in prefix and VTEP[leaf] in json.dumps(route)
        for block in (routes or {}).values()
        if isinstance(block, dict)
        for prefix, route in block.items()
    )


def asked(leaf, family):
    "The leaf's kernel asks the host for the address."
    return "PROBE" in (kernel_row(leaf, HOST[family]) or {}).get("state", [])


def expect_behind(leaf, family, limit=SOON):
    expect_within(partial(check_behind, leaf, family), None, limit)


def expect_mac(leaf):
    expect_within(partial(check_mac, leaf), None, SOON, wait=0.1)


def check_link(link):
    status = "/sys/class/net/%s/bonding_slave/mii_status" % link
    found = get_topogen().net["h1"].cmd("cat %s" % status).strip()
    return None if found == "up" else "%s is %s" % (link, found)


def host_lives_at(leaf):
    """Where a case begins: the host is there and says so until both leaves know.
    A leaf holds the port of a segment down for a moment when it starts."""
    for link in LINK.values():
        _, found = run_and_expect(partial(check_link, link), None, count=60, wait=1)
        assert found is None, found
    move(leaf)

    def check():
        for family in HOST:
            speak(family)
        return check_behind(leaf, "ipv4") or check_behind(leaf, "ipv6")

    _, found = run_and_expect(check, None, count=60, wait=1)
    assert found is None, found


def host_goes_to(leaf, family):
    "The host moves and asks for its gateway once, as a host does that is told of it."
    move(leaf)
    speak(family)
    expect_behind(leaf, family)
