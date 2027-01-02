# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The topology, the triggers and the looks of the bgp_evpn_remote_end modules.

          h1   hr       hs         h2       hm              h4
            \\ /        /  \\        |       /  \\             |
          +-----+     /    \\    +-----+   /    \\ +-----+   +-----+
          | pe1 |----+      +---| pe2 |--+      +| pe3 |   | pe4 |
          +--+--+               +--+--+          +--+--+   +--+--+
             |                     |                |         |
             +---------------------+----- s1 -------+---------+

pe1 is the router under test: what its zebra and its kernel have of the
hosts and VTEPs that only its bgpd knows. All four are VTEPs of one EVPN
domain over the default VRF (iBGP, a session between each two) with the
bridge domain bd100 (VNI 100, br100, 10.10.100.0/24) of the tenant T1 (VRF
t1, L3VNI 4001).

- h1 is a host of bd100 at pe1, hr a router in a subnet of its own
  (10.10.200.0/24) that pe1 routes, and a BGP neighbor of pe1 in T1.
- h2 is a host at pe2 alone, h4 one at pe4 alone.
- hm is behind the segment REMOTE, on hostbond2 of pe2 and pe3.
- m2 is a MAC address without an IP address at pe2 (on the port quiet2).
- pe4 tells 198.51.100.4/32 of T1 in an IP prefix route, hr 192.0.2.9/32 in
  its session with pe1.
- hs is a host of bd100 on the segment SHARED, on hostbond1 of pe1 and pe2,
  that sends through pe1.
- m1 is a MAC address on SHARED that only pe2 has seen: at pe1 it is a local
  MAC with the mark of its peer.

Only pe1 has graceful restart, as a restarter. Before every test the bgpd of
each of its neighbors starts anew: for two minutes they say that they have
restarted themselves, so a new bgpd of pe1 does not wait for them (RFC 4724,
section 4.1) and selects its routes at once. How it waits is not what these
modules test.

Frames are counted where they arrive, by the echo requests a host's kernel
has received: they are measured one way, whatever the state of the way back.
"""

import ctypes
import errno
import json
import os
import signal
import socket

from lib import evpn_state, evpn_state_kernel, evpn_state_zebra, topotest
from lib.common_config import required_linux_kernel_version
from lib.mgmt_edit import (
    config_loads_ok,
    datastore,
    edit_ok,
    edits_ok,
    typed_merge,
    vrf_entry,
    vrf_xpath,
)
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))

PES = ("pe1", "pe2", "pe3", "pe4")
VTEP = {pe: "10.0.0.%s" % pe[2:] for pe in PES}
BGP = "/frr-bgp:bgp"
MODE = "/frr-bgp:bgp/all-instances/graceful-restart/mode"

SHARED = "03:44:38:39:ff:ff:01:00:00:01"
REMOTE = "03:44:38:39:ff:ff:02:00:00:02"

MACS = {
    "h1": "02:00:00:00:00:11",
    "h2": "02:00:00:00:00:12",
    "h4": "02:00:00:00:00:14",
    "hm": "02:00:00:00:00:50",
    "hs": "02:00:00:00:00:60",
    "m1": "02:00:00:00:01:01",
    "m2": "02:00:00:00:01:02",
}
IPS = {
    "h1": "10.10.100.11",
    "h2": "10.10.100.12",
    "h4": "10.10.100.14",
    "hm": "10.10.100.50",
    "hs": "10.10.100.60",
}
# what the tenant routes at pe1, by who tells it
PREFIXES = {
    "h2": IPS["h2"],
    "h4": IPS["h4"],
    "hm": IPS["hm"],
    "pe4": "198.51.100.4",
    "hr": "192.0.2.9",
}
# the router and the port of the hosts with one link
PORTS = {
    "h1": ("pe1", "pe1-eth1"),
    "h2": ("pe2", "pe2-eth1"),
    "h4": ("pe4", "pe4-eth1"),
}
# the router, the port and the bond of each link of the hosts with two. A host
# sends through the first
BONDED = {
    "hm": (("pe2", "pe2-eth2", "hostbond2"), ("pe3", "pe3-eth1", "hostbond2")),
    "hs": (("pe1", "pe1-eth3", "hostbond1"), ("pe2", "pe2-eth3", "hostbond1")),
}
# the port of each MAC address without a host
QUIET = {"m1": ("pe2", "hostbond1"), "m2": ("pe2", "quiet2")}

FAR = ("h2", "h4", "hm", "m2")
FAR_VTEPS = ("pe2", "pe3", "pe4")
NOTHING = {
    source: {"MACs": [], "neighbors": [], "VTEPs": []} for source in ("zebra", "kernel")
}


def remote(hosts=FAR, vteps=FAR_VTEPS):
    "What told() returns when hosts and vteps are there"
    return {
        source: {
            "MACs": sorted(hosts),
            "neighbors": sorted(host for host in hosts if host in IPS),
            "VTEPs": sorted(vteps),
        }
        for source in ("zebra", "kernel")
    }


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in PES:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    for host, (name, port) in PORTS.items():
        tgen.add_host(host, IPS[host] + "/24", "via 10.10.100.1")
        tgen.add_link(tgen.gears[name], tgen.gears[host], port, "%s-eth0" % host)
    tgen.add_router("hr")
    tgen.add_link(tgen.gears["pe1"], tgen.gears["hr"], "pe1-eth2", "hr-eth0")
    for host, links in BONDED.items():
        tgen.add_host(host, IPS[host] + "/24", "via 10.10.100.1")
        for number, (name, port, _) in enumerate(links):
            tgen.add_link(
                tgen.gears[name], tgen.gears[host], port, "%s-eth%d" % (host, number)
            )


def _bond(name, member):
    "The commands that put member into the bond name, a port of br100"
    return [
        "ip link add %s type bond mode active-backup miimon 100" % name,
        "ip link set %s down" % member,
        "ip link set %s master %s" % (member, name),
        "ip link set %s master br100" % name,
        "ip link set %s up" % member,
        "ip link set %s up" % name,
    ]


def _linux(pe):
    number = int(pe.name[2:])
    lines = [
        "sysctl -w net.ipv4.ip_forward=1",
        "sysctl -w net.ipv4.conf.all.rp_filter=0",
        "sysctl -w net.ipv4.conf.default.rp_filter=0",
        "ip link add t1 type vrf table 1001",
        "ip link set t1 up",
        # what a host said once stays for the whole module
        "ip link add br100 address 00:00:5e:00:64:01 type bridge stp_state 0"
        " ageing_time 360000",
        "ip link add br4001 address 00:00:5e:00:40:%02x type bridge stp_state 0"
        % number,
    ]
    for vni in (100, 4001):
        lines += [
            "ip link set br%d addrgenmode none" % vni,
            "ip link set br%d master t1" % vni,
            "ip link set br%d up" % vni,
            "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
            % (vni, vni, VTEP[pe.name]),
            "ip link set vxlan%d master br%d addrgenmode none" % (vni, vni),
            "bridge link set dev vxlan%d learning off neigh_suppress on" % vni,
            "ip link set vxlan%d up" % vni,
        ]
    lines += ["ip addr add 10.10.100.1/24 dev br100"]
    lines += [
        "ip link set %s master br100 up" % port
        for name, port in PORTS.values()
        if name == pe.name
    ]
    if pe.name == "pe1":
        lines += ["ip link set pe1-eth2 master t1 up"]
    if pe.name == "pe4":
        lines += ["ip addr add %s/32 dev t1" % PREFIXES["pe4"]]
    for links in BONDED.values():
        for name, port, bond in links:
            if name == pe.name:
                lines += _bond(bond, port)
    if pe.name == "pe2":
        lines += [
            "ip link add quiet2 type dummy",
            "ip link set quiet2 master br100 up",
        ]
    pe.cmd_raises(" && ".join(lines))
    # a neighbor that is silent for a minute stays, whatever else runs
    topotest.neigh_gc_stale_time(pe)
    # and stays reachable: a router with a segment tells only of those
    topotest.neigh_reachable_time(pe, 4 * 3600 * 1000)


def _hosts(tgen):
    for name in list(PORTS) + list(BONDED):
        host = tgen.gears[name]
        device = "%s-eth0" % name
        # its kernel says nothing by itself that a router could learn
        host.cmd_raises("sysctl -w net.ipv6.conf.all.disable_ipv6=1")
        if name in BONDED:
            device = "bond"
            host.cmd_raises("ip addr flush dev %s-eth0" % name)
            host.cmd_raises(
                "ip link add bond type bond mode active-backup miimon 100"
                " all_slaves_active 1 num_grat_arp 0"
            )
            for number in (0, 1):
                member = "%s-eth%d" % (name, number)
                host.cmd_raises("ip link set %s down" % member)
                host.cmd_raises("ip link set %s master bond" % member)
                host.cmd_raises("ip link set %s up" % member)
        host.cmd_raises("ip link set %s address %s" % (device, MACS[name]))
        host.cmd_raises("ip link set %s up" % device)
        host.cmd_raises("ip addr replace %s/24 dev %s" % (IPS[name], device))
        host.cmd_raises("ip route replace default via 10.10.100.1")
    # what they send does not wait for an answer to an ARP request
    for sender, device in (("h1", "h1-eth0"), ("hs", "bond"), ("h4", "h4-eth0")):
        for name in set(IPS) - {sender}:
            tgen.gears[sender].cmd_raises(
                "ip neigh replace %s lladdr %s dev %s nud permanent"
                % (IPS[name], MACS[name], device)
            )


def _svi_of_its_own(pe):
    """br100 becomes a VLAN-aware bridge with svi100 as the SVI of its one VLAN:
    what the kernel does to an SVI does not touch the bridge"""
    pe.cmd_raises(
        " && ".join(
            [
                "ip addr del 10.10.100.1/24 dev br100",
                "ip link set br100 nomaster",
                "ip link set br100 type bridge vlan_default_pvid 100",
                "ip link set br100 type bridge vlan_filtering 1",
                "bridge vlan add dev br100 vid 100 self",
                "ip link add link br100 name svi100 type vlan id 100",
                "ip link set svi100 addrgenmode none",
                "ip link set svi100 master t1",
                "ip link set svi100 up",
                "ip addr add 10.10.100.1/24 dev svi100",
            ]
        )
    )
    SVI["pe1"] = "svi100"


def start(mod, svi_of_its_own=False):
    """The topology of mod, a generator for its fixture. br100 is its own SVI,
    or at pe1 a bridge with an SVI on it"""
    SVI["pe1"] = "br100"
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    if required_linux_kernel_version("5.15") is not True:
        pytest.skip("Linux kernel >= 5.15 is required")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    _hosts(tgen)
    for name in PES:
        _linux(tgen.gears[name])
        if svi_of_its_own and name == "pe1":
            _svi_of_its_own(tgen.gears[name])
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.gears["hr"].load_frr_config(
        os.path.join(CWD, "hr/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    tgen.gears["hr"].cmd_raises("ip route replace default via 10.10.200.1")
    yield tgen
    tgen.stop_topology()


#
# looks
#


def expect(func, want, what, count=60):
    "func() returns want within count seconds, else the test fails"
    ok, got = topotest.run_and_expect(func, want, count=count, wait=1)
    assert ok, "%s: %s, not %s" % (what, got, want)


def holds(func, want, what, reads=5, count=30):
    "func() returns want in reads looks one after the other, within count"
    good = []

    def look():
        got = func()
        if got != want:
            good.clear()
            return got
        good.append(got)
        return want if len(good) >= reads else "%d good looks" % len(good)

    expect(look, want, what, count=count + reads)


def keeps(func, want, what, reads=5):
    "func() returns want now and in each of reads looks, one a second"
    seen = []

    def look():
        seen.append(func())
        return seen[-1] != want or len(seen) >= reads

    topotest.run_and_expect(look, True, count=reads, wait=1)
    assert seen[-1] == want, "%s, look %d: %s, not %s" % (
        what,
        len(seen),
        seen[-1],
        want,
    )


def becomes(func, want, what, looks=4):
    "func() returns want in one of looks looks: for a look that takes seconds"
    seen = []

    def look():
        seen.append(func())
        return seen[-1] == want or len(seen) >= looks

    topotest.run_and_expect(look, True, count=max(looks, 15), wait=1)
    assert seen[-1] == want, "%s: %s, not %s" % (what, seen[-1], want)


def _names(keys, table):
    "The names of keys in table, a key of no name as it is"
    names = {value: name for name, value in table.items()}
    return sorted(names.get(key, key) for key in keys)


def told(vni=100):
    """What pe1's zebra has of VNI vni from bgpd and what its kernel has of
    it through the VXLAN device: MAC addresses, neighbors and VTEPs."""
    pe1 = get_topogen().gears["pe1"]
    intent = evpn_state.intent(pe1)
    key = intent.instance(vni)
    zebra = evpn_state_zebra.read(pe1, intent)["entries"]
    kernel = evpn_state_kernel.read(pe1, intent)["entries"]

    def rows(entries, kind, mine):
        return [
            ident[2]
            for ident, entry in entries.items()
            if ident[:2] == (key, kind) and mine(entry)
        ]

    def bgpds(entry):
        return any(owner.startswith("bgpd") for owner in entry["owners"])

    def remote_row(entry):
        return any(
            row.get("ifname") == "vxlan%d" % vni and row.get("state") != "permanent"
            for row in entry["value"]["rows"]
        )

    return {
        "zebra": {
            "MACs": _names(rows(zebra, evpn_state.MAC, bgpds), MACS),
            "neighbors": _names(rows(zebra, evpn_state.MACIP, bgpds), IPS),
            "VTEPs": _names(rows(zebra, evpn_state.VTEP, bgpds), VTEP),
        },
        "kernel": {
            "MACs": _names(rows(kernel, evpn_state.MAC, remote_row), MACS),
            "neighbors": _names(
                rows(kernel, evpn_state.MACIP, lambda e: "zebra" in e["owners"]), IPS
            ),
            "VTEPs": _names(rows(kernel, evpn_state.VTEP, lambda e: True), VTEP),
        },
    }


def _show(pe, command):
    "The JSON object pe answers command with, empty if it has none"
    out = pe.vtysh_cmd(command + " json", isjson=True)
    return out if isinstance(out, dict) else {}


def segment(esi=REMOTE):
    "The VTEPs pe1's zebra has for the segment esi, by name"
    shown = _show(get_topogen().gears["pe1"], "show evpn es %s" % esi)
    return _names([vtep["vtep"] for vtep in shown.get("vteps", [])], VTEP)


def sync_mark():
    """Whether pe1's zebra has the mark of a peer on its local MAC m1. It
    stays for pe1's mac-holdtime, 10 seconds, after the peer's route went."""
    shown = _show(
        get_topogen().gears["pe1"], "show evpn mac vni 100 mac %s" % MACS["m1"]
    )
    entry = shown.get(MACS["m1"], shown)
    return bool(entry.get("peerActive") or entry.get("peerProxy"))


def group_of_hm():
    "The VTEPs of the next hop group pe1's kernel has for hm's MAC, by name"
    pe1 = get_topogen().gears["pe1"]
    rows = json.loads(pe1.cmd_raises("bridge -j fdb show dev vxlan100") or "[]")
    ids = [row["nhid"] for row in rows if row["mac"] == MACS["hm"] and "nhid" in row]
    hops = {
        row["id"]: row
        for row in json.loads(pe1.cmd_raises("ip -j nexthop show") or "[]")
    }
    members = [
        hops.get(member["id"], {}).get("gateway")
        for nhid in ids
        for member in hops.get(nhid, {}).get("group", [])
    ]
    return _names(members, VTEP)


def routed_to_hm():
    """What pe1's kernel has to route to hm: its host route in t1, and the
    VTEPs of the segment as neighbors on br4001 and as destinations of a
    router MAC on vxlan4001"""
    pe1 = get_topogen().gears["pe1"]

    def rows(command):
        return json.loads(pe1.cmd_raises(command) or "[]")

    routes = rows("ip -j route show table 1001 %s/32" % IPS["hm"])
    return {
        "route": len(routes),
        "neighbors": _names(
            {
                row["dst"]
                for row in rows("ip -j neigh show dev br4001")
                if row["dst"] in (VTEP["pe2"], VTEP["pe3"]) and row.get("lladdr")
            },
            VTEP,
        ),
        "router MACs": _names(
            {
                row["dst"]
                for row in rows("bridge -j fdb show dev vxlan4001")
                if row.get("dst") in (VTEP["pe2"], VTEP["pe3"])
                and row["mac"] != "00:00:00:00:00:00"
            },
            VTEP,
        ),
    }


def tenant_routes():
    """The routes of bgpd in t1 that pe1's kernel has: to the remote hosts
    (from their MAC/IP routes), to the prefix pe4 tells as an IP prefix
    route, and to the one of hr, pe1's own neighbor in t1"""
    pe1 = get_topogen().gears["pe1"]
    rows = json.loads(pe1.cmd_raises("ip -j route show table 1001") or "[]")
    there = {row["dst"] for row in rows}
    return [name for name, prefix in PREFIXES.items() if prefix in there]


ROUTED = {"route": 1, "neighbors": ["pe2", "pe3"], "router MACs": ["pe2", "pe3"]}


def echoes(host):
    "The echo requests host's kernel has received so far"
    lines = get_topogen().gears[host].cmd_raises("cat /proc/net/snmp").splitlines()
    names, values = [line.split() for line in lines if line.startswith("IcmpMsg:")] or (
        [],
        [],
    )
    return int(dict(zip(names, values)).get("InType8", 0))


def arrived(host, sender="h1", broadcast=False):
    """How many of three echo requests of sender arrive at host: to host's
    own address, or to all of the subnet"""
    before = echoes(host)
    get_topogen().gears[sender].cmd(
        "ping -c 3 -i 0.2 -W 1 %s" % ("-b 10.10.100.255" if broadcast else IPS[host])
    )
    return echoes(host) - before


def frames():
    """How many of three frames of a host arrive at another one: of h1 at h2
    and h4, behind one VTEP each, and at h4 when it sends to everybody, and of
    hs, which is on a segment of pe1 and pe2 and sends through pe1, at h4"""
    return {
        "h1 to h2": arrived("h2"),
        "h1 to h4": arrived("h4"),
        "h1 to all, at h4": arrived("h4", broadcast=True),
        "hs to h4": arrived("h4", "hs"),
    }


ALL_ARRIVE = {
    "h1 to h2": 3,
    "h1 to h4": 3,
    "h1 to all, at h4": 3,
    "hs to h4": 3,
}
NONE_ARRIVES = {way: 0 for way in ALL_ARRIVE}


def bd100_at_bgpd(field):
    "field of pe1's bgpd for VNI 100, None if it has none"
    return _show(get_topogen().gears["pe1"], "show bgp l2vpn evpn vni 100").get(field)


def bd100_down_at_zebra():
    "Why pe1's zebra does not serve VNI 100, None while it does"
    shown = _show(get_topogen().gears["pe1"], "show evpn vni 100")
    return shown.get("downReason") if shown.get("state") == "Down" else None


def domain_reason():
    "Why pe1's bgpd has the domain dc off, None while it is on"
    shown = _show(get_topogen().gears["pe1"], "show bgp l2vpn evpn domain")
    return shown.get("dc", {}).get("reason")


#
# hosts and VTEPs that leave and come back
#


def _local_macs(pe):
    "The MAC addresses that are local at pe, as its zebra has them"
    macs = _show(pe, "show evpn mac vni 100").get("macs", {})
    return [mac for mac, entry in macs.items() if entry.get("type") == "local"]


def has_routes_of(pe, what):
    """Whether pe's bgpd has a MAC/IP route of the host or MAC address what,
    or a multicast route of the VTEP what"""
    key = "[32]:[%s]" % VTEP[what] if what in VTEP else "[%s]" % MACS[what]
    kind = "multicast" if what in VTEP else "macip"
    return key in pe.vtysh_cmd("show bgp l2vpn evpn route type %s json" % kind)


def leaves(what):
    """what (a host, a MAC address or a VTEP) is gone, and no router has a
    route of it: pe1 neither, if it has BGP"""
    tgen = get_topogen()
    _leaves(tgen, what)
    for name in PES:
        expect(
            lambda pe=tgen.gears[name]: has_routes_of(pe, what),
            False,
            "a route of %s at %s" % (what, name),
        )


def _leaves(tgen, what):
    if what in VTEP:
        tgen.gears[what].cmd_raises("ip link set vxlan100 down")
        return
    if what in QUIET:
        pe, port = QUIET[what]
        tgen.gears[pe].cmd_raises(
            "bridge fdb del %s dev %s master" % (MACS[what], port)
        )
    else:
        pe, _ = PORTS[what]
        tgen.gears[what].cmd_raises("ip link set %s-eth0 down" % what)
        tgen.gears[pe].cmd_raises("ip neigh flush dev br100 to %s" % IPS[what])
    expect(
        lambda: MACS[what] in _local_macs(tgen.gears[pe]),
        False,
        "%s at %s" % (what, pe),
    )


def _all_there(tgen):
    "Every host and VTEP is there and has spoken"
    for name in PES:
        tgen.gears[name].cmd_raises("ip link set vxlan100 up")
    for name, port in QUIET.items():
        tgen.gears[port[0]].cmd_raises(
            "bridge fdb replace %s dev %s master dynamic" % (MACS[name], port[1])
        )
    for host in PORTS:
        tgen.gears[host].cmd_raises("ip link set %s-eth0 up" % host)
        tgen.gears[host].cmd_raises("ip route replace default via 10.10.100.1")
    for host, links in BONDED.items():
        # the sending link that the host had before its other link went down
        tgen.gears[host].cmd_raises(
            "ip link set bond type bond active_slave %s-eth0" % host
        )
        for name, port, _ in links:
            tgen.gears[name].cmd_raises("ip link set %s up" % port)
    for host in list(PORTS) + list(BONDED):
        expect(
            lambda h=host: " 0% packet loss"
            in tgen.gears[h].cmd("ping -c 1 -W 1 10.10.100.1"),
            True,
            "%s reaches its gateway" % host,
        )
    tgen.gears["hr"].cmd("ping -c 1 -W 1 10.10.200.1")


#
# triggers at pe1
#


def underlay_bgp(there):
    "pe1's default VRF has its BGP, or none, in one commit"
    pe1 = get_topogen().gears["pe1"]
    if there:
        edits_ok(pe1, [typed_merge(pe1, "default", {"frr-bgp:bgp": BGP_OF["pe1"]})])
    else:
        edit_ok(pe1, "delete", vrf_xpath("default", BGP))


BGP_OF = {}
# the SVI of bd100, set by start()
SVI = {}


def svi_vrf(vrf):
    "The SVI of bd100 at pe1 is in vrf, another than the tenant's or none too"
    pe1 = get_topogen().gears["pe1"]
    pe1.cmd_raises(
        "ip link set %s %s" % (SVI["pe1"], "master %s" % vrf if vrf else "nomaster")
    )


def tenant_vrf(there, svi=True):
    """pe1 has the VRF device of the tenant, with the devices of the tenant in
    it, or has it not: the kernel puts them into the default VRF then. svi:
    the SVI of bd100 goes back into it with the others"""
    pe1 = get_topogen().gears["pe1"]
    has = "t1" in [
        row["ifname"] for row in json.loads(pe1.cmd_raises("ip -j link show type vrf"))
    ]
    if there == has:
        return
    if not there:
        pe1.cmd_raises("ip link del t1")
        return
    devices = ["br4001", "pe1-eth2"] + ([SVI["pe1"]] if svi else [])
    pe1.cmd_raises(
        "ip link add t1 type vrf table 1001 && ip link set t1 up && "
        + " && ".join("ip link set %s master t1" % device for device in devices)
    )


def restart_mode(mode):
    "The graceful restart mode of all of pe1's instances"
    leaf = {"frr-bgp:mode": mode}
    edit_ok(get_topogen().gears["pe1"], "merge", MODE, leaf)


def stale_time(seconds):
    "How long pe1's zebra keeps what a lost session with bgpd told it"
    path = MODE.rsplit("/", 1)[0] + "/rib-stale-time"
    edit_ok(
        get_topogen().gears["pe1"], "merge", path, {"frr-bgp:rib-stale-time": seconds}
    )


def stop_bgpd(sig=signal.SIGTERM):
    "pe1's bgpd ends by sig, and is gone"
    pe1 = get_topogen().gears["pe1"]
    if sig == signal.SIGKILL:
        pe1.killDaemons(["bgpd"])
        return
    bgpd = pe1.claim_locked_pidfile("/var/run/frr/bgpd.pid")
    assert bgpd is not None, "bgpd does not run on pe1"
    try:
        assert bgpd.signal(sig), "bgpd on pe1 has exited"
        expect(bgpd.running, False, "bgpd on pe1 runs")
    finally:
        bgpd.close()
    pe1.cmd_raises("rm -f /var/run/frr/bgpd.pid /var/run/frr/bgpd.vty")


def start_bgpd():
    pe1 = get_topogen().gears["pe1"]
    pe1.startDaemons(["bgpd"])
    config_loads_ok(pe1)


def sessions_to_zebra(cut=False):
    """How many connections pe1's bgpd has to zebra. cut ends each of them
    under both daemons, which live on: a shutdown of the socket, as the file
    a duplicate of bgpd's descriptor is (pidfd_getfd(2)). bgpd closes all of
    them as soon as one has ended, so each is held before the first one is
    shut down."""
    pe1 = get_topogen().gears["pe1"]
    libc = ctypes.CDLL(None, use_errno=True)
    bgpd = pe1.claim_locked_pidfile("/var/run/frr/bgpd.pid")
    assert bgpd is not None, "bgpd does not run on pe1"
    found = []
    try:
        for fd in os.listdir("/proc/%d/fd" % bgpd.pid):
            try:
                if not os.readlink("/proc/%d/fd/%s" % (bgpd.pid, fd)).startswith(
                    "socket:"
                ):
                    continue
            except FileNotFoundError:
                continue
            copy = libc.syscall(438, bgpd.pidfd, int(fd), 0)
            if copy < 0 and ctypes.get_errno() == errno.EBADF:
                # closed since the look at its link
                continue
            assert copy >= 0, "pidfd_getfd: %s" % os.strerror(ctypes.get_errno())
            sock = socket.socket(fileno=copy)
            try:
                peer = sock.getpeername()
            except OSError:
                peer = None
            if isinstance(peer, str) and peer.endswith("zserv.api"):
                found.append(sock)
            else:
                sock.close()
        if cut:
            for sock in found:
                sock.shutdown(socket.SHUT_RDWR)
    finally:
        for sock in found:
            sock.close()
        bgpd.close()
    return len(found)


#
# the start of every test
#


def _put_right(tgen):
    "Take back what an earlier test left, with bgpd running"
    pe1 = tgen.gears["pe1"]
    for name in ("pe2", "pe3", "pe4", "hr"):
        tgen.gears[name].killDaemons(["bgpd"])
        tgen.gears[name].startDaemons(["bgpd"])
    if pe1.net.daemonsNotRunning():
        start_bgpd()
    for name in PES:
        BGP_OF.setdefault(
            name, vrf_entry(tgen.gears[name], "default").get("frr-bgp:bgp")
        )
    if "frr-bgp:bgp" not in vrf_entry(pe1, "default"):
        underlay_bgp(True)
    if '"restarter"' not in json.dumps(datastore(pe1, "running", MODE)):
        restart_mode("restarter")
    svi_vrf("t1")
    _all_there(tgen)


def complete():
    "All that pe1 has while everything is there"
    return (
        told(),
        segment(),
        group_of_hm(),
        routed_to_hm(),
        tenant_routes(),
        sync_mark(),
    )


COMPLETE = (remote(), ["pe2", "pe3"], ["pe2", "pe3"], ROUTED, list(PREFIXES), True)


def _device_again(pe1):
    "pe1's VXLAN device goes down and up, which takes all of the VNI away"
    pe1.cmd_raises("ip link set vxlan100 down")
    expect(lambda: told()["zebra"], NOTHING["zebra"], "no VNI 100")
    pe1.cmd_raises("ip link set vxlan100 up")


def _bgpd_again(_pe1):
    stop_bgpd(signal.SIGKILL)
    start_bgpd()


def begin():
    """Before a trigger: every host and VTEP is there, pe1 has them and
    frames arrive. Where an earlier test left more or less, pe1 starts again
    from its VXLAN device, then from its bgpd."""
    tgen = get_topogen()
    for name in PES:
        assert not tgen.gears[name].check_router_running() or name == "pe1"
    _put_right(tgen)
    for put_right in (_device_again, _bgpd_again):
        if topotest.run_and_expect(complete, COMPLETE, count=20, wait=1)[0]:
            break
        pe1 = tgen.gears["pe1"]
        for command in (
            "show bgp vrf t1 ipv4 unicast %s/32 json" % IPS["hm"],
            "show bgp l2vpn evpn es-vrf json",
        ):
            logger.info("pe1, %s: %s", command, pe1.vtysh_cmd(command))
        put_right(pe1)
    expect(complete, COMPLETE, "all of pe1's state", count=30)
    expect(frames, ALL_ARRIVE, "frames of h1", count=5)
    expect(lambda: arrived("hm"), 3, "frames of h1 at hm", count=10)
    expect(lambda: arrived("hm", "hr"), 3, "packets of hr at hm", count=10)
    return tgen
