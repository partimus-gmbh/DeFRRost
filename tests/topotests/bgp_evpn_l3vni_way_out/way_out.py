# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Topology, devices and checks of the bgp_evpn_l3vni_way_out modules.

    leaf1 --+
    leaf2 --+-- s1 (10.0.0.0/24, the VTEP addresses are the links')
    leaf3 --+

    hm, dual-homed: hm-eth0 - leaf2-eth1, hm-eth1 - leaf3-eth1, one
    all-active Ethernet segment in VLAN-less bridges of the VNI 100

The tenant red has the L3VNI 5000 on all leaves and the bridge domain of
the VNI 100, blue has the L3VNI 6000 on leaf1 only and leaks red's routes
with their EVPN forwarding. leaf1 is the router under test: the routed
interface (SVI) of its L3VNI 5000 is replaced while it runs, in the ways an
operator does it. Its routes of red are

    10.2.0.1/32, 10.3.0.1/32 and their IPv6 siblings   an IP prefix route
    10.100.0.50/32, fd00:100::50/128                   hm, by a next-hop group
    10.66.0.0/24, fd00:66::/64                         behind hm, by gateway IP

The state is read from zebra's JSON and from the kernel's, and a ping tells
whether the tenant reaches the other side.
"""

import json
import os

from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.evpn_segment import add_segment_bridge
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen
from lib.topolog import logger

CWD = os.path.dirname(os.path.realpath(__file__))

VTEPS = {"leaf1": "10.0.0.1", "leaf2": "10.0.0.2", "leaf3": "10.0.0.3"}
TABLES = {"red": 1001, "blue": 1002}
L3VNIS = {"red": 5000, "blue": 6000}

# the two layouts of the bridge br5000: its own SVI without VLAN filtering,
# the VLAN interface of VLAN 500 with it
OWN = "br5000"
VLAN = "br5000.500"

PREFIX = {4: ["10.2.0.1/32", "10.3.0.1/32"], 6: ["fd00:2::1/128", "fd00:3::1/128"]}
HOST = {4: ["10.100.0.50/32"], 6: ["fd00:100::50/128"]}
GATEWAY = {4: ["10.66.0.0/24"], 6: ["fd00:66::/64"]}

# seconds the routes of a tenant have to follow its SVI
FOLLOW = 15


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in VTEPS:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("hm", "10.100.0.50/24", "via 10.100.0.2")
    for num, name in enumerate(("leaf2", "leaf3")):
        tgen.add_link(
            tgen.gears[name], tgen.gears["hm"], name + "-eth1", "hm-eth%d" % num
        )


def run(node, *commands):
    for command in commands:
        node.cmd_raises(command)


def number(leaf):
    return int(leaf.name[-1])


def tenant(leaf, vrf):
    run(
        leaf,
        f"ip link add {vrf} type vrf table {TABLES[vrf]}",
        f"ip link set {vrf} up",
    )


def bridge(leaf, name, vrf=None, up=True):
    "a bridge without VLAN filtering whose MAC does not follow its ports"
    mac = "02:00:00:0%d:%s" % (number(leaf), "50:0%s" % name[-1])
    if name == "br6000":
        mac = "02:00:00:0%d:60:00" % number(leaf)
    run(
        leaf,
        f"ip link add {name} address {mac} type bridge stp_state 0 mcast_snooping 0",
        f"ip link set {name} addrgenmode none",
    )
    if vrf:
        run(leaf, f"ip link set {name} master {vrf}")
    if up:
        run(leaf, f"ip link set {name} up")


def vxlan(leaf, vni, master):
    run(
        leaf,
        f"ip link add vxlan{vni} type vxlan id {vni} dstport 4789"
        f" local {VTEPS[leaf.name]} nolearning",
        f"ip link set vxlan{vni} addrgenmode none",
        f"ip link set vxlan{vni} master {master}",
        f"ip link set vxlan{vni} up",
    )


def svi(leaf, name, vlan, vrf="red", link="br5000", up=True):
    "a VLAN interface on the bridge link"
    run(
        leaf,
        f"ip link add link {link} name {name} type vlan id {vlan}",
        f"ip link set {name} addrgenmode none",
        f"ip link set {name} master {vrf}",
    )
    if up:
        run(leaf, f"ip link set {name} up")


def vlan_of_vni(leaf, bridge_, device, vlan, vni):
    "vlan carries vni on the single VXLAN device"
    run(
        leaf,
        f"bridge vlan add vid {vlan} dev {bridge_} self",
        f"bridge vlan add dev {device} vid {vlan}",
        f"bridge vlan add dev {device} vid {vlan} tunnel_info id {vni}",
    )


def single_device(leaf, num, vlan, vni, vrf, port=4789):
    "the single VXLAN device vxlan<num> on the bridge br<num>, with one L3VNI on it"
    name, device = f"br{num}", f"vxlan{num}"
    run(
        leaf,
        f"ip link add {name} address 02:00:00:0{number(leaf)}:{num}:00 type bridge"
        " stp_state 0 mcast_snooping 0 vlan_filtering 1",
        f"ip link set {name} addrgenmode none",
        f"ip link add {device} type vxlan dstport {port} local {VTEPS[leaf.name]}"
        " nolearning external ttl 64",
        f"ip link set {device} addrgenmode none",
        f"ip link set {device} master {name}",
        f"bridge link set dev {device} vlan_tunnel on",
        f"bridge link set dev {device} learning off",
    )
    vlan_of_vni(leaf, name, device, vlan, vni)
    run(leaf, f"ip link set {name} up", f"ip link set {device} up")
    svi(leaf, f"vlan{vlan}", vlan, vrf=vrf, link=name)


def port_vlan(leaf, vlan, old=1, link="br5000"):
    "vlan is the access VLAN of vxlan5000 and carried by the bridge itself"
    run(
        leaf,
        f"bridge vlan add vid {vlan} dev {link} self",
        f"bridge vlan add vid {vlan} dev vxlan5000 pvid untagged",
        f"bridge vlan del vid {old} dev vxlan5000",
    )


def filtering(leaf, value, link="br5000"):
    run(leaf, f"ip link set {link} type bridge vlan_filtering {value}")


def devices(leaf, segment=True):
    "red with the L3VNI 5000 in the OWN layout, and the bridge domain"
    num = number(leaf)
    tenant(leaf, "red")
    bridge(leaf, OWN, "red")
    vxlan(leaf, 5000, OWN)
    run(
        leaf,
        f"ip address add 10.{num}.0.1/32 dev red",
        f"ip address add fd00:{num}::1/128 dev red nodad",
        "sysctl -w net.ipv4.ip_forward=1",
        "sysctl -w net.ipv6.conf.all.forwarding=1",
    )
    mac = "02:00:00:0%d:01:00" % number(leaf)
    add_segment_bridge(leaf, 100, VTEPS[leaf.name], "red", mac=mac)
    run(
        leaf,
        "ip link set br100 addrgenmode none",
        f"ip address add 10.100.0.{num}/24 dev br100",
        f"ip address add fd00:100::{num}/64 dev br100 nodad",
    )
    if leaf.name == "leaf1":
        tenant(leaf, "blue")
        bridge(leaf, "br6000", "blue")
        vxlan(leaf, 6000, "br6000")
    elif segment:
        run(
            leaf,
            "ip link add hostbond1 type bond mode active-backup miimon 100",
            f"ip link set {leaf.name}-eth1 down",
            f"ip link set {leaf.name}-eth1 master hostbond1",
            f"ip link set {leaf.name}-eth1 up",
            "ip link set hostbond1 master vb100",
            "ip link set hostbond1 up",
        )


def host(hm):
    "hm's active-backup bond over both links"
    run(
        hm,
        "ip addr flush dev hm-eth0",
        "ip link add bond0 type bond mode active-backup miimon 100"
        " all_slaves_active 1 num_grat_arp 0",
        "ip link set bond0 address 02:00:00:00:00:50",
    )
    for member in ("hm-eth0", "hm-eth1"):
        run(
            hm,
            f"ip link set {member} down",
            f"ip link set {member} master bond0",
            f"ip link set {member} up",
        )
    run(
        hm,
        "ip link set bond0 up",
        "ip addr add 10.100.0.50/24 dev bond0",
        "ip -6 addr add fd00:100::50/64 dev bond0 nodad",
        "ip route replace default via 10.100.0.2",
        "ip -6 route replace default via fd00:100::2",
    )


def fpm_log(leaf):
    return os.path.join(leaf.gearlogdir, "fpm_listener_messages.log")


def start(name):
    tgen = Topogen(build_topo, name)
    tgen.start_topology()
    for gear in tgen.gears.values():
        if hasattr(gear, "cmd_raises") and gear.name != "s1":
            topotest.neigh_gc_stale_time(gear)
            topotest.neigh_reachable_time(gear)
    for leaf in tgen.routers().values():
        extra = [("bgpd", "--model")]
        if leaf.name == "leaf1":
            extra += [
                ("zebra", "-M dplane_fpm_nl"),
                ("fpm_listener", "-o %s" % fpm_log(leaf)),
            ]
        devices(leaf)
        leaf.load_frr_config(
            os.path.join(CWD, leaf.name, "frr.conf"), extra_daemons=extra
        )
    host(tgen.gears["hm"])
    tgen.start_router()
    for leaf in tgen.routers().values():
        config_loads_ok(leaf)
    return tgen


#
# what a node has
#


def family(prefix):
    return 6 if ":" in prefix else 4


def zebra_route(leaf, vrf, prefix):
    "the entry of the selected route, {} if there is none"
    ip = "ipv6" if family(prefix) == 6 else "ip"
    got = leaf.vtysh_cmd(f"show {ip} route vrf {vrf} {prefix} json", isjson=True) or {}
    for entry in got.get(prefix, []):
        if entry.get("selected"):
            return entry
    return {}


def zebra_devices(leaf, vrf, prefix):
    "the interfaces of the active next hops of the selected route"
    hops = zebra_route(leaf, vrf, prefix).get("nexthops", [])
    return sorted(
        {
            hop.get("interfaceName", "none")
            for hop in hops
            if hop.get("active") and not hop.get("recursive")
        }
    )


def kernel_devices(leaf, vrf, prefix):
    "the devices of the route in the kernel's table of vrf, by JSON"
    out = leaf.cmd_raises(
        f"ip -j -{family(prefix)} route show table {TABLES[vrf]} {prefix}"
    )
    found = set()
    for route in json.loads(out or "[]"):
        for hop in route.get("nexthops", [route]):
            if hop.get("dev"):
                found.add(hop["dev"])
    return sorted(found)


def leaves(leaf, prefix):
    "the leaves red's route to prefix goes to, [] unless the kernel has it"
    hops = zebra_route(leaf, "red", prefix).get("nexthops", [])
    if not kernel_devices(leaf, "red", prefix):
        return []
    # an IPv6 route has the IPv4-mapped address
    return sorted(
        {
            hop["ip"].rsplit(":", 1)[-1]
            for hop in hops
            if hop.get("active") and "ip" in hop
        }
    )


def ways_out(leaf, vrf, prefixes):
    return {
        prefix: (zebra_devices(leaf, vrf, prefix), kernel_devices(leaf, vrf, prefix))
        for prefix in prefixes
    }


def ifindex(leaf, name):
    return int(leaf.cmd_raises(f"cat /sys/class/net/{name}/ifindex"))


def reached(leaf, prefix, vrf="red"):
    "one of five echo requests of the tenant is answered"
    address = prefix.split("/")[0]
    ping = "ping -6" if family(prefix) == 6 else "ping"
    status, _, _ = leaf.net.cmd_status(
        f"{ping} -c 5 -i 0.2 -W 1 -w 3 -I {vrf} {address}", warn=False
    )
    return status == 0


def routers_on(leaf, device):
    "the other leaves whose router MAC the kernel has on device"
    found = set()
    for entry in json.loads(leaf.cmd_raises(f"ip -j neigh show dev {device}") or "[]"):
        if entry.get("lladdr") and entry["dst"] in VTEPS.values():
            found.add(entry["dst"])
    return sorted(found)


def instance(leaf, vni=5000):
    "state and SVI of the L3VNI in zebra"
    got = leaf.vtysh_cmd(f"show evpn vni {vni} json", isjson=True) or {}
    return got.get("state"), got.get("sviIntf")


def evpn_prefix(leaf, prefix):
    "bgpd has an IP prefix route to prefix in its EVPN table"
    got = leaf.vtysh_cmd("show bgp l2vpn evpn route type prefix json", isjson=True)
    address = "[%s]" % prefix.split("/")[0]
    return any(
        name.startswith("[5]") and name.endswith(address)
        for routes in (got or {}).values()
        if isinstance(routes, dict)
        for name in routes
    )


def held_route(leaf, prefix):
    "the next hop of BGP's route, selected or not"
    ip = "ipv6" if family(prefix) == 6 else "ip"
    got = leaf.vtysh_cmd(f"show {ip} route vrf red {prefix} json", isjson=True) or {}
    for entry in got.get(prefix, []):
        if entry.get("protocol") == "bgp":
            return entry["nexthops"][0]
    return None


#
# checks
#


def soon(func, what, desc, count=60):
    "func() is what, for a state that only has to come"
    _, result = topotest.run_and_expect(func, what, count=count, wait=1)
    assert result == what, f"{desc}: wanted {what}, got {result}"


def leave_by(leaf, vrf, prefixes, device, limit=FOLLOW):
    "every route leaves by device, for zebra and in the kernel, within limit"
    want = {prefix: ([device], [device]) for prefix in prefixes}
    return topotest.expect_within(
        lambda: ways_out(leaf, vrf, prefixes),
        want,
        limit,
        desc=f"the routes of {vrf} leave by {device}",
    )


def speak(tgen):
    "hm talks to both of its leaves, so they announce it"
    hm = tgen.gears["hm"]
    for num in (2, 3):
        hm.run(f"ping -c 2 -i 0.2 -W 1 10.100.0.{num}")
        hm.run(f"ping -6 -c 2 -i 0.2 -W 1 fd00:100::{num}")


def converged(tgen, device, vrfs=("red", "blue")):
    "all routes are there, leave by device and forward"
    leaf = tgen.gears["leaf1"]
    prefixes = [
        p for table in (PREFIX, HOST, GATEWAY) for v in (4, 6) for p in table[v]
    ]
    leaked = PREFIX[4] + PREFIX[6]
    want = {p: ([device], [device]) for p in prefixes}

    def red():
        got = ways_out(leaf, "red", prefixes)
        if any(got[p] != want[p] for p in HOST[4] + HOST[6]):
            speak(tgen)
        return got

    soon(red, want, f"red's routes leave by {device} before the change")
    if "blue" in vrfs:
        want = {p: ([device], [device]) for p in leaked}
        soon(
            lambda: ways_out(leaf, "blue", leaked),
            want,
            f"the leaked routes leave by {device} before the change",
        )
    for prefix in PREFIX[4] + PREFIX[6] + HOST[4] + HOST[6]:
        soon(
            lambda p=prefix: reached(leaf, p),
            True,
            f"{prefix} answers before the change",
        )


def go_to(tgen, names):
    "red's routes to hm go to the leaves names and to no other"
    leaf = tgen.gears["leaf1"]
    want = {p: sorted(VTEPS[name] for name in names) for v in (4, 6) for p in HOST[v]}

    def got():
        found = {prefix: leaves(leaf, prefix) for prefix in want}
        if found != want and names:
            speak(tgen)
        return found

    soon(got, want, f"red's routes to hm go to {names}")


def segment_link(tgen, name, up):
    "the link of the leaf name to hm, its part of the Ethernet segment"
    run(tgen.gears[name], f"ip link set {name}-eth1 {'up' if up else 'down'}")


def layout(tgen, device):
    """The L3VNI 5000 of leaf1 is made anew in the layout of device, whatever a
    case before has left, and everything has converged."""
    leaf = tgen.gears["leaf1"]
    links = json.loads(leaf.cmd_raises("ip -j link show"))
    names = {link["ifname"] for link in links}
    for name in sorted(names & {"vxlan5000", "br5000", "br5001"}):
        run(leaf, f"ip link del {name}")
    bridge(leaf, "br5000", "red" if device == OWN else None)
    vxlan(leaf, 5000, "br5000")
    if device == VLAN:
        port_vlan(leaf, 500)
        filtering(leaf, 1)
        svi(leaf, VLAN, 500)
    soon(lambda: instance(leaf), ("Up", device), "the L3VNI before the change")
    converged(tgen, device)
    logger.info("layout %s is ready", device)


def stop_bgpd(tgen):
    kill_router_daemons(tgen, "leaf1", ["bgpd"])


def start_bgpd(tgen):
    start_router_daemons(tgen, "leaf1", ["bgpd"])


#
# ways to replace the SVI: the first layout, the steps, the new SVI
#


def filter_with_prepared_vlans(leaf):
    "the VLANs are ready, filtering is switched on, then the SVI is made"
    port_vlan(leaf, 500)
    want = {prefix: ([OWN], [OWN]) for prefix in PREFIX[4] + PREFIX[6]}
    soon(lambda: ways_out(leaf, "red", list(want)), want, "the VLANs change nothing")
    filtering(leaf, 1)
    soon(lambda: instance(leaf)[0], "Down", "the L3VNI with filtering and no SVI")
    svi(leaf, VLAN, 500)


def filter_in_one_go(leaf):
    "the same by a script, which waits for nobody"
    port_vlan(leaf, 500)
    filtering(leaf, 1)
    svi(leaf, VLAN, 500)


def filter_with_default_vlan(leaf):
    "the default VLAN of the bridge becomes the L3VNI's VLAN"
    filtering(leaf, 1)
    soon(lambda: instance(leaf)[0], "Down", "the L3VNI with filtering and no SVI")
    run(leaf, "bridge vlan add vid 1 dev br5000 self")
    svi(leaf, "br5000.1", 1)


def filter_with_prepared_svi(leaf):
    "all of the new layout is ready, filtering is switched on last"
    port_vlan(leaf, 500)
    svi(leaf, VLAN, 500)
    soon(lambda: instance(leaf), ("Up", OWN), "the L3VNI with VLANs unfiltered")
    filtering(leaf, 1)


def filter_then_vlans(leaf):
    "what ifreload does: the bridge, its ports, the VLAN interface"
    filtering(leaf, 1)
    port_vlan(leaf, 500)
    svi(leaf, VLAN, 500)


def filter_off(leaf):
    "back to a bridge that is its own SVI"
    run(leaf, "ip link set br5000 master red")
    filtering(leaf, 0)
    run(leaf, f"ip link del {VLAN}")


def other_bridge(leaf):
    "the VXLAN device moves to a bridge that is ready"
    bridge(leaf, "br5001", "red")
    run(leaf, "ip link set vxlan5000 master br5001")


def other_vlan(leaf):
    "the VXLAN device gets another access VLAN whose SVI is ready"
    svi(leaf, "br5000.501", 501)
    port_vlan(leaf, 501, old=500)


def deleted_and_made(leaf):
    "the SVI is deleted and one with another name made"
    run(leaf, f"ip link del {VLAN}")
    svi(leaf, "l3red", 500)


def renamed(leaf):
    "the SVI gets another name, down for a moment as older kernels ask"
    run(
        leaf,
        f"ip link set {VLAN} down",
        f"ip link set {VLAN} name l3red",
        "ip link set l3red up",
    )


WAYS = {
    "filter_with_prepared_vlans": (OWN, filter_with_prepared_vlans, VLAN),
    "filter_in_one_go": (OWN, filter_in_one_go, VLAN),
    "filter_with_default_vlan": (OWN, filter_with_default_vlan, "br5000.1"),
    "filter_with_prepared_svi": (OWN, filter_with_prepared_svi, VLAN),
    "filter_then_vlans": (OWN, filter_then_vlans, VLAN),
    "filter_off": (VLAN, filter_off, OWN),
    "other_bridge": (OWN, other_bridge, "br5001"),
    "other_vlan": (VLAN, other_vlan, "br5000.501"),
    "deleted_and_made": (VLAN, deleted_and_made, "l3red"),
    "renamed": (VLAN, renamed, "l3red"),
}

# the ways that leave the old SVI in the VRF, up
FILTERED = ["filter_with_prepared_vlans", "filter_with_default_vlan"]
