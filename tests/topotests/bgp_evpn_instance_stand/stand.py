#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the modules of bgp_evpn_instance_stand share: the devices of the two
VTEPs, the bridge domains and the IP-VRFs of frr-services, and what zebra, its
bgpd and the kernel show of an EVPN instance.

r1 has a VXLAN device for each VNI, r2 one device for all of them (a VLAN of
its bridge mapped to each VNI). r1 has a bridge for each group of cases, so
that a change of one bridge leaves the instances of the others alone.

Each router has an address in each IP-VRF and advertises it to the other one.
"""

import json
import os

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons
from lib.evpn_segment import carry_vni, segment_ok
from lib.mgmt_edit import config, edits_ok, vrf_edits
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}

# the VLAN of each VNI, on both routers
VLANS = {100: 10, 200: 20, 300: 30, 1000: 99, 2000: 98}
L2_VNIS = (100, 200, 300)
L3_VNI, OTHER_L3_VNI = 1000, 2000
# r1's bridge of each VNI, r2 has br0 alone
BRIDGES = {100: "br0", 200: "br0", 300: "br3", 1000: "br9", 2000: "br8"}
# the IP-VRF of each VNI, the table of each and the net of its addresses
TENANTS = {100: "RED", 200: "RED", 300: "RED", 1000: "RED", 2000: "BLUE"}
TABLES = {"RED": 10, "BLUE": 20}
NETS = {"RED": "10.201.%s.1", "BLUE": "10.202.%s.1"}


def sh(router, *cmds):
    for cmd in cmds:
        router.cmd_raises(cmd)


def mac_of(router, dev):
    return router.cmd_raises("cat /sys/class/net/%s/address" % dev).strip()


def bridge(router, name, vrf="RED", extra=""):
    "A bridge with VLAN filtering in vrf, so that it can be an SVI there."
    sh(
        router,
        "ip link add %s type bridge stp_state 0 vlan_filtering 1"
        " vlan_default_pvid 0 mcast_snooping 0 %s" % (name, extra),
        "ip link set %s addrgenmode none" % name,
        "ip link set %s master %s" % (name, vrf),
        "ip link set %s up" % name,
    )


def port(router, name, br, vid):
    "An access port of the VLAN vid: hosts are written behind it."
    sh(
        router,
        "ip link add %s type dummy" % name,
        "ip link set %s master %s addrgenmode none" % (name, br),
        "bridge vlan add vid %d dev %s pvid untagged" % (vid, name),
        "ip link set %s up" % name,
    )


def svi(router, br, vid, vrf="RED", up=True):
    sh(
        router,
        "bridge vlan add vid %d dev %s self" % (vid, br),
        "ip link add link %s name vlan%d type vlan id %d" % (br, vid, vid),
        "ip link set vlan%d addrgenmode none" % vid,
        "ip link set vlan%d master %s" % (vid, vrf),
        "ip addr add 10.%d.0.%s/24 dev vlan%d" % (vid, router.name[1:], vid),
    )
    if up:
        sh(router, "ip link set vlan%d up" % vid)


def vxlan(router, vni, br, vid, segment=False):
    """A VXLAN device for vni alone, an access port of the VLAN vid. Beside a
    segment it is external, and the VLAN is mapped to the VNI."""
    kind = "external vnifilter" if segment else "id %d" % vni
    sh(
        router,
        "ip link add vxlan%d type vxlan %s dstport 4789 local %s nolearning"
        % (vni, kind, LO[router.name]),
        "ip link set vxlan%d master %s addrgenmode none" % (vni, br),
        "bridge link set dev vxlan%d learning off" % vni,
    )
    if segment:
        carry_vni(router, "vxlan%d" % vni, vni, vid)
    else:
        sh(router, "bridge vlan add vid %d dev vxlan%d pvid untagged" % (vid, vni))
    sh(router, "ip link set vxlan%d up" % vni)


def single(router):
    "The device of many VNIs, without a VLAN and down."
    sh(
        router,
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % LO[router.name],
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on learning off",
    )


def address(router, vrf):
    "The router's own address in vrf."
    return NETS[vrf] % router.name[1:]


def map_vni(router, vni, vid):
    "The VLAN vid of the single device's port is vni."
    sh(router, "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vid, vni))


def devices(r1, r2, segment=False):
    for router in (r1, r2):
        for vrf, table in TABLES.items():
            sh(
                router,
                "ip link add %s type vrf table %d" % (vrf, table),
                "ip link set %s up" % vrf,
                "ip addr add %s/32 dev %s" % (address(router, vrf), vrf),
            )
    for br, vrf in {BRIDGES[vni]: TENANTS[vni] for vni in VLANS}.items():
        bridge(r1, br, vrf)
    for vni, vid in VLANS.items():
        port(r1, "h%d" % vid, BRIDGES[vni], vid)
        svi(r1, BRIDGES[vni], vid, TENANTS[vni])
        vxlan(r1, vni, BRIDGES[vni], vid, segment)
    bridge(r2, "br0")
    single(r2)
    for vni, vid in VLANS.items():
        port(r2, "h%d" % vid, "br0", vid)
        svi(r2, "br0", vid, TENANTS[vni])
        sh(r2, "bridge vlan add vid %d dev vxlan0" % vid)
        map_vni(r2, vni, vid)
    sh(r2, "ip link set vxlan0 up")


def configuration(router):
    "What router's bgpd and zebra are told."
    peer = "2" if router.name == "r1" else "1"
    bgp = {
        "autonomous-system": 65000,
        "router-id": LO[router.name],
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1." + peer, "remote-as": 65000}],
    }
    tenants = [
        {
            "name": vrf,
            "type": "tenant",
            "frr-services:l3vpn": {
                "domain": [
                    {
                        "name": "dc",
                        "evpn": {
                            "l3vni": vni,
                            "ip-prefix-routes": {"ipv4": {"advertise": "enable"}},
                        },
                    }
                ]
            },
            "frr-bgp:bgp": {
                "autonomous-system": 65000,
                "router-id": LO[router.name],
                "network-requires-rib-route": False,
                "address-family": {
                    "ipv4-unicast": {
                        "network": [{"prefix": address(router, vrf) + "/32"}]
                    }
                },
            },
        }
        for vni, vrf in ((L3_VNI, "RED"), (OTHER_L3_VNI, "BLUE"))
    ]
    return {
        "frr-vrf:vrf": [
            {"name": "default", "type": "underlay", "frr-bgp:bgp": bgp},
            *tenants,
        ],
        "frr-services:services": {
            "domain": [
                {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
            ],
            "vpls": [
                {
                    "name": "bd%d" % vni,
                    "vrf": "RED",
                    "domain": [{"name": "dc", "evpn": {"vni": vni}}],
                }
                for vni in L2_VNIS
            ],
        },
    }


def configure(router):
    edits_ok(router, vrf_edits("merge", configuration(router)))


def expect(fn, *args, count=60, wait=1, **kwargs):
    "Run fn(*args, **kwargs) until it answers None."
    _, result = topotest.run_and_expect(
        lambda: fn(*args, **kwargs), None, count=count, wait=wait
    )
    assert result is None, result


def show(router, cmd):
    "The JSON answer of cmd, None where it gives none: no answer is no absence."
    try:
        return json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None


def add_hosts(tgen):
    "A host behind each VTEP, both in the subnet of VNI 100."
    for number in (1, 2):
        router, host = "r%d" % number, "h%d" % number
        tgen.add_host(host, "10.10.0.1%d/24" % number, "via 10.10.0.%d" % number)
        name = "%s-%s" % (router, host)
        tgen.add_link(tgen.gears[router], tgen.gears[host], name, "eth0")


def enslave_hosts(r1, r2):
    for router, name in ((r1, "r1-h1"), (r2, "r2-h2")):
        sh(
            router,
            "ip link set %s master br0 addrgenmode none" % name,
            "bridge vlan add vid 10 dev %s pvid untagged" % name,
            "ip link set %s up" % name,
        )


# the host with a link to each VTEP, an Ethernet segment, and that segment
HM_MAC, HM_IP = "00:00:5e:00:53:aa", "10.10.0.20"
SEGMENT = "hostbond1"
ESI = "03:44:38:39:ff:ff:01:00:00:01"


def add_segment_host(tgen):
    tgen.add_host("hm", HM_IP + "/24", "via 10.10.0.1")
    for number in (1, 2):
        router = tgen.gears["r%d" % number]
        tgen.add_link(router, tgen.gears["hm"], router.name + "-hm", "eth%d" % number)


def attach_segment(tgen):
    """hm bonds its two links. It takes frames from both and sends on one, see
    hm_sends_to(). Each VTEP has its link in a bond of its own, the segment, an
    access port of VLAN 10."""
    hm = tgen.gears["hm"]
    sh(
        hm,
        "ip addr flush dev eth1",
        "ip link add bond0 type bond mode active-backup miimon 100"
        " all_slaves_active 1 num_grat_arp 0",
        "ip link set bond0 address " + HM_MAC,
    )
    for member in ("eth1", "eth2"):
        sh(
            hm,
            "ip link set %s down" % member,
            "ip link set %s master bond0" % member,
            "ip link set %s up" % member,
        )
    sh(hm, "ip link set bond0 up", "ip addr add %s/24 dev bond0" % HM_IP)
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        sh(
            router,
            "ip link add %s type bond mode active-backup miimon 100" % SEGMENT,
            "ip link set %s-hm down" % name,
            "ip link set %s-hm master %s" % (name, SEGMENT),
            "ip link set %s-hm up" % name,
            "ip link set %s master br0 addrgenmode none" % SEGMENT,
            "bridge vlan add vid 10 dev %s pvid untagged" % SEGMENT,
            "ip link set %s up" % SEGMENT,
        )


def configure_segment(router):
    config(router, "configure terminal\nevpn mh startup-delay 0\n")
    segment_ok(router, SEGMENT, ESI)


def hm_sends_to(tgen, router):
    "hm sends on its link to router alone."
    member = "eth" + router.name[1:]
    sh(tgen.gears["hm"], "ip link set bond0 type bond active_slave " + member)


def started(request, hosts=False, segment=False):
    "The two VTEPs, configured, every instance up on both."
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    def topology(tgen):
        for name in ("r1", "r2"):
            tgen.add_router(name)
        tgen.add_switch("s1")
        for name in ("r1", "r2"):
            tgen.gears["s1"].add_link(tgen.gears[name])
        if hosts:
            add_hosts(tgen)
        if segment:
            add_segment_host(tgen)

    tgen = Topogen(topology, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    devices(r1, r2, segment)
    if hosts:
        enslave_hosts(r1, r2)
    if segment:
        attach_segment(tgen)
    for router in (r1, r2):
        router.load_frr_config(
            os.path.join(CWD, router.name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    for router in (r1, r2):
        expect(backend, router)
        configure(router)
        if segment:
            configure_segment(router)
    for router in (r1, r2):
        for vni in VLANS:
            expect(serves, router, vni)
    return tgen


def backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


#
# what is shown
#


def at_zebra(router, vni):
    return show(router, "show evpn vni %d json" % vni) or {}


def at_bgpd(router, vni):
    return show(router, "show bgp l2vpn evpn vni %d json" % vni) or {}


def told(router, vni):
    "bgpd has the instance as one zebra announced."
    return at_bgpd(router, vni).get("inKernel") == "True"


def svi_of(entry):
    "The SVI in zebra's entry of an L2 or an L3 instance, None without one."
    name = entry.get("sviIntf", entry.get("sviInterface"))
    return None if name == "None" else name


def stands(router, vni, **fields):
    """zebra shows the instance with fields. svi names the SVI in either kind
    of instance."""
    entry = at_zebra(router, vni)
    entry["svi"] = svi_of(entry)
    wrong = {k: entry.get(k) for k, v in fields.items() if entry.get(k) != v}
    return (
        "%s: VNI %d has %s, not %s" % (router.name, vni, wrong, fields)
        if wrong
        else None
    )


def serves(router, vni, svi_name=None):
    "The instance has its SVI, and bgpd is told of it with this SVI."
    svi_name = svi_name or "vlan%d" % VLANS[vni]
    wrong = stands(router, vni, svi=svi_name)
    if wrong:
        return wrong
    if vni not in L2_VNIS:
        wrong = stands(router, vni, state="Up")
        if wrong:
            return wrong
    bgp = at_bgpd(router, vni)
    if bgp.get("inKernel") != "True":
        return "%s: bgpd is not told of VNI %d: %s" % (router.name, vni, bgp)
    if vni in L2_VNIS and bgp.get("sviInterface") != svi_name:
        return "%s: bgpd has the SVI %s for VNI %d, not %s" % (
            router.name,
            bgp.get("sviInterface"),
            vni,
            svi_name,
        )
    return None


def withdrawn(router, vni):
    "bgpd is not told of the instance, or was told of its end."
    if show(router, "show bgp l2vpn evpn vni json") is None:
        return "%s: no answer of bgpd" % router.name
    if told(router, vni):
        return "%s: bgpd still has VNI %d" % (router.name, vni)
    return None


def exchanged(router):
    """The peer's routes are those of the session of now: at its start the ones
    that were kept of the session before can go until it has sent them again."""
    summary = show(router, "show bgp l2vpn evpn summary json") or {}
    peers = summary.get("peers", {})
    state = {
        name: (peer.get("state"), peer.get("pfxRcd")) for name, peer in peers.items()
    }
    if peers and all(up == "Established" and routes for up, routes in state.values()):
        return None
    return "%s: %s" % (router.name, state)


def bgpd_at_zebra(router):
    "What zebra counts of its bgpd's session, None without one."
    for client in (show(router, "show zebra client json") or {}).get("bgp", []):
        if client.get("asynchronous"):
            return client
    return None


def announced(router, kind="l3vni"):
    """How many L3 instances zebra announced to bgpd and took back, one by one,
    with kind "vni" how many L2 instances."""
    client = bgpd_at_zebra(router)
    if client is None:
        return None
    count = client["evpn"][kind]
    return {"add": count["add"], "delete": count["delete"]}


def announced_since(router, before, add, delete, kind="l3vni"):
    "zebra has announced add instances since before, and taken back delete."
    want = {"add": before["add"] + add, "delete": before["delete"] + delete}
    got = announced(router, kind)
    return None if got == want else "%s: %s, not %s" % (router.name, got, want)


def asked(router):
    "bgpd has asked a zebra started now for all instances, and has the answer."
    client = bgpd_at_zebra(router)
    if client is None or not client["evpn"]["replayRequest"]["all"]:
        return "%s: bgpd has not asked zebra: %s" % (router.name, client)
    if client["fifo"]["inputCount"] or client["fifo"]["outputCount"]:
        return "%s: messages between bgpd and zebra are under way" % router.name
    return None


def router_mac_at(router, peer, dev):
    "router has the MAC of peer's SVI dev as the router MAC of the L3VNI."
    address_of = mac_of(peer, dev)
    out = show(router, "show evpn rmac vni %d json" % L3_VNI) or {}
    if address_of in out:
        return None
    return "%s: %s is no router MAC, those are %s" % (
        router.name,
        address_of,
        list(out),
    )


def mac(router, vni, address, kind):
    "zebra has the MAC as kind (local, remote), or not at all with None."
    out = show(router, "show evpn mac vni %d json" % vni)
    if out is None:
        return "%s: no answer for the MACs of VNI %d" % (router.name, vni)
    got = out.get("macs", {}).get(address, {}).get("type")
    if got == kind:
        return None
    return "%s: %s is %s in VNI %d, not %s" % (router.name, address, got, vni, kind)


def neighbor(router, vni, address, kind):
    "The same for a neighbor."
    out = show(router, "show evpn arp-cache vni %d json" % vni)
    if out is None:
        return "%s: no answer for the neighbors of VNI %d" % (router.name, vni)
    got = out.get(address, {}).get("type")
    if got == kind:
        return None
    return "%s: %s is %s in VNI %d, not %s" % (router.name, address, got, vni, kind)


def bridge_row(router, dev, address, vlans, others=()):
    """The bridge's rows of the MAC behind dev are those of vlans, None: no VLAN.
    One in a VLAN of others may be there too."""
    rows = json.loads(router.cmd_raises("bridge -j fdb show dev %s" % dev))
    got = {
        row.get("vlan") for row in rows if row["mac"] == address and row.get("master")
    }
    if got - set(others) == set(vlans):
        return None
    return "%s: %s has rows in %s on %s, not in %s" % (
        router.name,
        address,
        got,
        dev,
        vlans,
    )


def pings(router, peer, vrf):
    "The peer's address in vrf answers the one of router."
    out = router.cmd(
        "ping -I %s -I %s -c 1 -W 1 %s"
        % (vrf, address(router, vrf), address(peer, vrf))
    )
    if " 0% packet loss" in out:
        return None
    return "%s does not reach %s in %s: %s" % (router.name, peer.name, vrf, out)


def alias_seen(router, dev, alias):
    "zebra has handled the link message that brought the alias."
    out = show(router, "show interface %s json" % dev) or {}
    got = out.get(dev, {}).get("OsDescription")
    return None if got == alias else "%s has the alias %s" % (dev, got)


def seen_down(router, dev):
    "zebra has handled the link message that says dev is down."
    out = show(router, "show interface %s json" % dev) or {}
    got = out.get(dev, {}).get("administrativeStatus")
    return None if got == "down" else "%s is %s" % (dev, got)


#
# what a restart shows
#


def view(router, vnis):
    "What zebra and bgpd show of where the instances stand."
    keys = (
        "vlan",
        "bridge",
        "tenantVrf",
        "vxlanInterface",
        "vxlanIntf",
        "sviInterface",
        "sviIntf",
        "state",
        "downReason",
        "routerMac",
    )
    out = {}
    for vni in vnis:
        entry = at_zebra(router, vni)
        out[vni] = {key: entry.get(key) for key in keys}
        out[vni]["told"] = told(router, vni)
    return out


def start(router, daemon):
    error = router.net.startRouterDaemons([daemon], replay_config=False)
    assert error == "", error
    if daemon == "zebra":
        for what in ("vxlan", "events", "kernel"):
            router.vtysh_cmd("debug zebra %s" % what)


def end(router, daemon):
    kill_router_daemons(router.tgen, router.name, [daemon], save_config=False)


def zebra_restart(router):
    "What bgpd asks of the new zebra is answered: nothing of the start is under way."
    end(router, "zebra")
    start(router, "zebra")
    expect(asked, router)


def same_after_restart(router, *vnis):
    "A zebra started now shows the instances as the one that saw the events."
    before = view(router, vnis)
    zebra_restart(router)

    def same():
        after = view(router, vnis)
        return None if after == before else "before %s, after %s" % (before, after)

    expect(same)


def bounce(router, *devs):
    "Each device down and up: its instances are bound again."
    for dev in devs:
        sh(router, "ip link set %s down" % dev, "ip link set %s up" % dev)
