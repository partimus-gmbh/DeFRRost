# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A default route to a pair of firewalls, one active and one standby, in an EVPN
fabric: what the modules of this directory share.

Two VTEPs know the firewalls' LAN, the bridge domain bd100 (VNI 100,
10.0.100.0/24 and 2001:db8:100::/64) of the tenant T10. Both advertise
0.0.0.0/0 and ::/0 as IP prefix routes with the floating address of the
firewalls (10.0.100.1, 2001:db8:100::1) as gateway IP (RFC 9136 section 4.1).
The node "edge" has only the L3VNI 4001 of T10. It finds the active firewall by
the MAC/IP route of the floating address, which only the VTEP of the active
one advertises, so a failover moves that route and no IP prefix route.

    hc --- edge ---+         +--- VTEP 1 --- fw1 ---+
                   +- spine -+                      +--- wan
                             +--- VTEP 2 --- fw2 ---+

hc sends to a host in the WAN. The firewalls hide it behind their own address
there (masquerade), so the source that wan sees names the firewall a packet
went through, and an answer comes back only through that one.

The modules differ in what the firewalls are:
- test_wan_default_external.py: hosts with keepalived, each behind one leaf,
- test_wan_default_segment.py: hosts with keepalived, each on a multihomed
  Ethernet segment of both leaves,
- test_wan_default_vrrp.py: FRR itself, the VTEPs fw1 and fw2 with a set of
  redundancy-mode vrrp,
- test_wan_default_external_vrrp.py: the same with keepalived beside FRR and
  redundancy-mode external-vrrp.
- test_wan_default_originated.py and test_wan_default_originated_external.py: the
  first two and the VTEPs originate the default routes themselves, with the floating
  address of their export policy, and advertise no route of the tenant.
test_wan_default_originate.py and test_wan_default_export_map.py look at the origin
of the default routes alone.
"""

import json
import os
import subprocess
import sys
import time

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))

# pylint: disable=C0413
from lib.policy_statements import ROOT, entry, policy, statement
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.in_memory import InMemory
from lib.keepalived import Instance, Keepalived, stop_all
from lib.mgmt_edit import SERVICES, edits_ok, vrf_entry, vrf_xpath
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

from irb_edge_common import (
    access_port,
    add_macvlan,
    add_svi,
    addr,
    base_dataplane,
    keep_learned_neighbors,
    local_fdb,
    paths,
)

L2VNI, L3VNI = 100, 4001
VTEP = {
    "leaf1": "10.10.10.1",
    "leaf2": "10.10.10.2",
    "fw1": "10.10.10.1",
    "fw2": "10.10.10.2",
    "edge": "10.10.10.4",
}
FIREWALLS = ("fw1", "fw2")
OTHER = {"fw1": "fw2", "fw2": "fw1"}
FAMILIES = ("ipv4", "ipv6")
FLOATING = {"ipv4": "10.0.100.1", "ipv6": "2001:db8:100::1"}
DEFAULT = {"ipv4": "0.0.0.0/0", "ipv6": "::/0"}
VRID = 2
VRRP_MAC = {
    "ipv4": "00:00:5e:00:01:%02x" % VRID,
    "ipv6": "00:00:5e:00:02:%02x" % VRID,
}
LEAF_MAC = "02:00:00:00:64:01"
HOST = {"ipv4": "198.51.100.1", "ipv6": "2001:db8:51::1"}
WAN_SOURCE = {
    "203.0.113.11": "fw1",
    "2001:db8:113::11": "fw1",
    "203.0.113.12": "fw2",
    "2001:db8:113::12": "fw2",
}
# keepalived's priorities, what an active firewall falls to, the interval of the
# advertisements in seconds and the time after which a standby takes over
PRIORITY = {"fw1": 200, "fw2": 100}
LOW = 50
# the hold time of the BGP sessions in seconds
HOLD_TIME = 10
ADVERTISEMENT = 1
MASTER_DOWN = 4
# the seconds after which an active firewall announces the address again when another
# one has claimed it: keepalived's garp_master_delay, its default
ANNOUNCED_AGAIN = 5
# for so many seconds after its start zebra asks no host of an Ethernet segment that only
# announces its address, and advertises it when it has asked (doc/user/evpn.rst)
NOBODY_ASKED = 120

PACKETS = os.path.join(CWD, "packets.py")
PORT = 5000
INTERVAL = 0.01

IRB = SERVICES + "/vpls[name='bd100']/irb"
FLOATING_SET = IRB + "/anycast[name='floating']"

_wan = {}
WAN_LOG = "packets-at-wan.txt"


#
# topology and dataplane
#


def _build(tgen, vteps, lan):
    """The VTEPs, the spine and the edge on s1, the firewalls and wan on s2. lan
    makes the links between the leaves and the firewalls, None: the VTEPs are the
    firewalls."""
    fabric, wan = tgen.add_switch("s1"), tgen.add_switch("s2")
    for name in vteps + ("spine", "edge"):
        tgen.add_router(name)
        fabric.add_link(tgen.gears[name], nodeif=name + "-eth0")
    if lan:
        for name in FIREWALLS:
            tgen.add_host(name, "10.0.100.1%s/24" % name[-1], "via 10.0.100.254")
        lan(tgen)
    tgen.add_host("wan", "203.0.113.1/24", "via 203.0.113.254")
    for name in FIREWALLS:
        wan.add_link(tgen.gears[name], nodeif=name + "-wan")
    wan.add_link(tgen.gears["wan"], nodeif="wan-eth0")
    tgen.add_host("hc", "10.0.30.10/24", "via 10.0.30.1")
    tgen.add_link(tgen.gears["edge"], tgen.gears["hc"], "edge-eth1", "hc-eth0")


def start(mod, vteps, dataplane, lan=None, daemons=()):
    """Start the topology. dataplane(node) makes the devices of a VTEP beside
    those of the L3VNI, daemons run on the VTEPs beside those of frr.conf."""
    tgen = Topogen(lambda t: _build(t, vteps, lan), mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        extra = [("bgpd", "--model")]
        if name != "spine":
            vnis = (L3VNI,) if name == "edge" else (L2VNI, L3VNI)
            base_dataplane(router, vnis=vnis, local=VTEP[name])
            mac = "02:be:ef:00:%02x:a1" % int(VTEP[name].rsplit(".", 1)[1])
            add_svi(router, L3VNI, mac)
            local_fdb(router, mac, L3VNI)
        if name in vteps:
            dataplane(router)
            extra += daemons
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"), extra_daemons=extra)
    tgen.gears["edge"].cmd_raises("ip link set edge-eth1 master t10")
    _host_routes(tgen)
    keep_learned_neighbors(tgen)
    tgen.start_router()
    # it answers each packet, whatever the disk of the log directory does
    _wan["files"] = InMemory(tgen.logdir)
    logfile = _wan["files"].path(WAN_LOG)
    _wan["process"] = tgen.gears["wan"].popen(
        ["python3", PACKETS, "echo", HOST["ipv4"], HOST["ipv6"], str(PORT)],
        stdout=open(logfile, "w"),
        stderr=open(logfile + ".errors", "w"),
    )
    return tgen


def stop(*speakers):
    "Stop what the tests started, then the topology."
    process = _wan.pop("process", None)
    if process:
        process.terminate()
        process.wait()
        _wan["files"].keep()
    stop_all(*speakers)
    get_topogen().stop_topology()


def _host_routes(tgen):
    hc, wan = tgen.gears["hc"], tgen.gears["wan"]
    hc.cmd_raises("ip -6 addr add 2001:db8:30::10/64 dev hc-eth0 nodad")
    hc.cmd_raises("ip -6 route add default via 2001:db8:30::1")
    wan.cmd_raises("ip -6 addr add 2001:db8:113::1/64 dev wan-eth0 nodad")
    wan.cmd_raises("ip addr add %s/32 dev lo" % HOST["ipv4"])
    wan.cmd_raises("ip -6 addr add %s/128 dev lo nodad" % HOST["ipv6"])


def masquerade(node):
    "What node sends to the WAN has its own address there."
    for command in ("iptables", "ip6tables"):
        node.cmd_raises(
            "%s -t nat -A POSTROUTING -o %s-wan -j MASQUERADE" % (command, node.name)
        )


def leaf_dataplane(leaf, ports):
    """bd100 with the leaves' shared gateway on the SVI, and ports in it."""
    svi = add_svi(leaf, L2VNI, LEAF_MAC, addrgen=False)
    for address in ("10.0.100.254/24", "2001:db8:100::fe/64", "fe80::fe/64"):
        addr(leaf, svi, address)
    local_fdb(leaf, LEAF_MAC, L2VNI)
    for port in ports:
        access_port(leaf, port, L2VNI)


def firewall_host(node, lan):
    """An external firewall: its addresses on the device lan and in the WAN, a
    default route there and one to hc's network by the leaves' gateway."""
    number = node.name[-1]
    node.cmd_raises("sysctl -w net.ipv4.ip_forward=1")
    node.cmd_raises("sysctl -w net.ipv6.conf.all.forwarding=1")
    node.cmd_raises("ip -4 addr flush dev %s-eth0" % node.name)
    wan = node.name + "-wan"
    for device, address in (
        (lan, "10.0.100.1%s/24" % number),
        (lan, "2001:db8:100::1%s/64" % number),
        (wan, "203.0.113.1%s/24" % number),
        (wan, "2001:db8:113::1%s/64" % number),
    ):
        addr(node, device, address)
    for route in (
        "default via 203.0.113.1",
        "10.0.30.0/24 via 10.0.100.254",
        "default via 2001:db8:113::1",
        "2001:db8:30::/64 via 2001:db8:100::fe",
    ):
        node.cmd_raises(
            "ip %s route replace %s" % ("-6" if "::" in route else "", route)
        )
    # The kernel of a standby speaks on keepalived's device, too: multicast listener
    # reports and neighbor solicitations with its own link-local address and the MAC of
    # VRRP. A switch and a VTEP learn that MAC at the standby from them. Only what the
    # floating address says may leave with that MAC.
    for rule in (
        "-s fe80::5e -j ACCEPT",
        "-s %s -j ACCEPT" % FLOATING["ipv6"],
        "-p icmpv6 -j DROP",
    ):
        node.cmd_raises("ip6tables -A OUTPUT -o ka-ipv6 " + rule)
    masquerade(node)


def firewall_vtep(node, devices=True):
    """FRR as the firewall: its own addresses on the SVI of bd100, its link to the WAN
    in the tenant. devices: with the floating address on a device per family, which has
    the MAC of VRRP."""
    number = node.name[-1]
    mac = "02:be:ef:00:%02x:64" % int(number)
    svi = add_svi(node, L2VNI, mac)
    addr(node, svi, "10.0.100.1%s/24" % number)
    addr(node, svi, "2001:db8:100::1%s/64" % number)
    local_fdb(node, mac, L2VNI)
    if devices:
        dev4 = add_macvlan(node, "floating4", svi, VRRP_MAC["ipv4"], mode="bridge")
        addr(node, dev4, FLOATING["ipv4"] + "/32")
        dev6 = add_macvlan(node, "floating6", svi, VRRP_MAC["ipv6"], mode="bridge")
        addr(node, dev6, "fe80::5e/64")
        addr(node, dev6, FLOATING["ipv6"] + "/128")
    node.cmd_raises("ip link set %s-wan master t10" % node.name)
    masquerade(node)


#
# the election
#


def keepalived(node, device, use_vmac):
    """keepalived on node: one instance per family with the floating address, the
    two in a sync group. use_vmac: the address has the MAC of VRRP on a device of
    its own, else the MAC of device."""
    vips = {
        "ipv4": [FLOATING["ipv4"] + "/32"],
        "ipv6": ["fe80::5e/64", FLOATING["ipv6"] + "/128"],
    }
    instances = [
        Instance(
            name=family,
            interface=device,
            vrid=VRID,
            priority=PRIORITY[node.name],
            advert_int=ADVERTISEMENT,
            vips=vips[family],
            use_vmac="ka-" + family if use_vmac else False,
        )
        for family in FAMILIES
    ]
    speaker = Keepalived(node)
    speaker.start(instances, {"floating": list(FAMILIES)})
    return speaker


def zebra_age(node):
    "The seconds since zebra has started on node."
    return int(node.cmd_raises("ps -o etimes= -p $(cat /var/run/frr/zebra.pid)"))


class Pair:
    """The two firewalls and the VTEPs. where: {firewall: the VTEPs that advertise
    the floating address while it is the active one}."""

    # the firewalls are hosts of Ethernet segments of the VTEPs
    on_segments = False

    def __init__(self, tgen, vteps, where):
        self.tgen = tgen
        self.vteps = vteps
        self.where = where

    def roles(self):
        "{firewall: the state of each family}, MASTER or BACKUP."
        raise NotImplementedError

    def set_priority(self, name, priority):
        "The firewall name gets the priority in the election."
        raise NotImplementedError

    def expect_active(self, active, without=()):
        "active is master of both families, the other firewall of none, or it is gone."
        wanted = {
            name: ["MASTER" if name == active else "BACKUP"] * len(FAMILIES)
            for name in FIREWALLS
            if name not in without
        }

        def _look():
            roles = self.roles()
            return {name: roles[name] for name in wanted}

        ok, got = topotest.run_and_expect(_look, wanted, count=60, wait=1)
        assert ok, "the election: %s, not %s" % (got, wanted)

    def settled(self, active="fw1", without=()):
        """active has the floating address, and the routes of all VTEPs but those of
        without say so. On an Ethernet segment they do once the youngest zebra asks the
        hosts that it has heard, or a packet does."""
        self.expect_active(active, without)
        seconds = 60
        if self.on_segments:
            age = min(zebra_age(self.tgen.gears[name]) for name in self.vteps)
            seconds = max(seconds, NOBODY_ASKED - age + 10)
        expect_routes(
            self.tgen,
            [name for name in self.where[active] if name not in without],
            [name for name in self.vteps if name not in without],
            seconds=seconds,
        )


class KeepalivedPair(Pair):
    "Firewalls with keepalived, speakers: {firewall: its Keepalived}."

    def __init__(self, tgen, vteps, where, speakers):
        super().__init__(tgen, vteps, where)
        self.speakers = speakers

    def roles(self):
        # an instance whose device has no link is in FAULT, it is no master either
        return {
            name: [
                "MASTER" if speaker.state(family) == "MASTER" else "BACKUP"
                for family in FAMILIES
            ]
            for name, speaker in self.speakers.items()
        }

    def set_priority(self, name, priority):
        self.speakers[name].set_priority(None, priority)


class VrrpdPair(Pair):
    "FRR's own sets of redundancy-mode vrrp."

    def roles(self):
        out = {}
        for name in FIREWALLS:
            routers = _json(self.tgen.gears[name], "show vrrp json")
            router = next((r for r in routers if r.get("vrid") == VRID), {})
            out[name] = [
                router.get(family, {}).get("status", "none").upper()
                for family in ("v4", "v6")
            ]
        return out

    def set_priority(self, name, priority):
        edits_ok(
            self.tgen.gears[name],
            [
                (
                    "merge",
                    FLOATING_SET + "/vrrp/priority",
                    {"frr-services:priority": priority},
                )
            ],
        )


def floating_set(node, mode):
    "node, a VTEP, has the floating address as a set of the redundancy-mode mode."
    data = {
        "name": "floating",
        "redundancy-mode": mode,
        "ipv4": [FLOATING["ipv4"]],
        "ipv6": {"link-local": "fe80::5e", "address": [FLOATING["ipv6"]]},
    }
    if mode == "vrrp":
        data["vrrp"] = {"group-id": VRID, "priority": PRIORITY[node.name]}
    else:
        data["auto-mac-id"] = VRID
    edits_ok(node, [("merge", IRB, {"frr-services:irb": {"anycast": [data]}})])


def originate_floating(*vteps):
    """T10 of these VTEPs advertises one IP prefix route of each family and no other:
    an originated default route, which the export policy gives the floating address as
    gateway IP. The static default route of the tenant stays, for the packets that
    arrive."""
    maps, routes = [], {}
    for family in FAMILIES:
        name = "FLOATING" + family[-1]
        gateway = {"evpn": {"gateway-ip": FLOATING[family]}}
        maps.append(statement(name, entry(10, {}, gateway)))
        routes[family] = {"originate-default-route": "enable", "export-policy": [name]}
    path = vrf_xpath(
        "T10", "/frr-services:l3vpn/domain[name='dc']/evpn/ip-prefix-routes"
    )
    for node in vteps:
        edits_ok(
            node,
            [
                ("merge", ROOT, policy(*maps)),
                ("remove", path, None),
                ("merge", path, {"frr-services:ip-prefix-routes": routes}),
            ],
        )


#
# routes
#


def _json(node, command):
    return json.loads(node.vtysh_cmd(command))


def default_routes(spine):
    """{family: {VTEP: (gateway IP, time of the last update)}} of the default routes
    that the spine has as IP prefix routes."""
    out = {family: {} for family in FAMILIES}
    table = _json(spine, "show bgp l2vpn evpn route detail type prefix json")
    for routes in table.values():
        if not isinstance(routes, dict):
            continue
        for prefix, route in routes.items():
            for family, net in (("ipv4", "0.0.0.0"), ("ipv6", "::")):
                if not prefix.startswith("[5]") or not prefix.endswith(
                    "[0]:[%s]" % net
                ):
                    continue
                for path in paths(route):
                    hop = path["nexthops"][0]["ip"]
                    out[family][hop] = (
                        path.get("gatewayIP"),
                        path["lastUpdate"]["epoch"],
                    )
    return out


def floating_routes(spine):
    "{family: the VTEPs whose MAC/IP route of the floating address the spine has}."
    out = {family: set() for family in FAMILIES}
    table = _json(spine, "show bgp l2vpn evpn route detail type macip json")
    for routes in table.values():
        if not isinstance(routes, dict):
            continue
        for prefix, route in routes.items():
            for family, address in FLOATING.items():
                if prefix.endswith("[%s]" % address):
                    out[family] |= {path["nexthops"][0]["ip"] for path in paths(route)}
    return out


def default_hops(edge):
    "{family: the VTEPs the kernel of the edge sends the default route to}."
    out = {}
    for family in FAMILIES:
        rows = json.loads(
            edge.cmd_raises(
                "ip -%s -j route show vrf t10 %s" % (family[-1], DEFAULT[family])
            )
            or "[]"
        )
        hops = [hop for row in rows for hop in row.get("nexthops", [row])]
        out[family] = {
            (hop.get("gateway") or hop.get("via", {}).get("host") or "?").replace(
                "::ffff:", ""
            )
            for hop in hops
        }
    return out


def expect_routes(tgen, floating, origins, hops=None, seconds=60):
    """The VTEPs floating, and no other, advertise the floating address, origins the
    default routes with it as gateway IP, and the edge sends to hops (floating
    unless given), after seconds at the latest."""
    spine, edge = tgen.gears["spine"], tgen.gears["edge"]
    addresses = {VTEP[name] for name in floating}
    wanted = {
        "floating address": dict.fromkeys(FAMILIES, addresses),
        "default routes": {
            family: {VTEP[name]: FLOATING[family] for name in origins}
            for family in FAMILIES
        },
        "the edge": dict.fromkeys(
            FAMILIES, addresses if hops is None else {VTEP[name] for name in hops}
        ),
    }

    def _look():
        return {
            "floating address": floating_routes(spine),
            "default routes": {
                family: {vtep: route[0] for vtep, route in routes.items()}
                for family, routes in default_routes(spine).items()
            },
            "the edge": default_hops(edge),
        }

    ok, got = topotest.run_and_expect(_look, wanted, count=seconds, wait=1)
    assert ok, "the routes are %s, not %s" % (got, wanted)


#
# packets
#


class Flow:
    """hc sends to the host in the WAN from the start to the end of the with
    statement, a packet of each family every INTERVAL. Afterwards:
    - lost: per family the packets without an answer,
    - gap: per family the longest time without an answer in seconds,
    - through: per family the packets that wan got through each firewall,
    - last: per family the firewall of the last answered packet."""

    runs = 0

    def __init__(self, what, record=None):
        self.what = what
        self.record = record
        self.process = None
        self.lost, self.gap, self.through, self.last = {}, {}, {}, {}

    def __enter__(self):
        Flow.runs += 1
        self.run = str(Flow.runs)
        arguments = [self.run, HOST["ipv4"], HOST["ipv6"], str(PORT), str(INTERVAL)]
        self.process = (
            get_topogen()
            .gears["hc"]
            .popen(
                ["python3", PACKETS, "send"] + arguments,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                universal_newlines=True,
            )
        )
        return self

    def __exit__(self, kind, _value, _traceback):
        out, _ = self.process.communicate()
        if kind is not None:
            return
        self._read(json.loads(out))
        said = {
            family: "%d lost, %.2f s without an answer, through %s"
            % (self.lost[family], self.gap[family], self.through[family])
            for family in FAMILIES
        }
        logger.info("packets, %s: %s", self.what, said)
        if self.record:
            for family, text in said.items():
                self.record("%s, %s" % (self.what, family), text)

    def _read(self, result):
        arrived = {family: {} for family in FAMILIES}
        with open(_wan["files"].path(WAN_LOG), encoding="utf-8") as log:
            for line in log:
                run, family, number, source = line.split()
                if run == self.run:
                    arrived[family][int(number)] = WAN_SOURCE.get(source, source)
        for family, got in result.items():
            answered = sorted(set(got["answered"]))
            self.lost[family] = got["sent"] - len(answered)
            marks = [-1] + answered + [got["sent"]]
            self.gap[family] = INTERVAL * max(
                after - before - 1 for before, after in zip(marks, marks[1:])
            )
            seen = arrived[family]
            self.through[family] = {
                name: sum(1 for value in seen.values() if value == name)
                for name in sorted(set(seen.values()))
            }
            self.last[family] = seen.get(answered[-1]) if answered else None


def expect_flow(active, count=30):
    "Every packet of a second goes through active and is answered."
    wanted = dict.fromkeys(FAMILIES, (0, active))

    def _look():
        with Flow("a look") as flow:
            time.sleep(1)
        return {
            family: (
                flow.lost[family],
                active
                if set(flow.through[family]) == {active}
                else flow.through[family],
            )
            for family in FAMILIES
        }

    ok, got = topotest.run_and_expect(_look, wanted, count=count, wait=1)
    assert ok, "packets lost and the firewall they took: %s, not %s" % (got, wanted)


def expect_moved(flow, active, limit):
    "The packets of flow ended up at active, with no gap longer than limit."
    assert flow.last == dict.fromkeys(
        FAMILIES, active
    ), "%s: the last packets of hc: %s" % (
        flow.what,
        flow.last,
    )
    assert (
        max(flow.gap.values()) <= limit
    ), "%s: %s s without an answer, more than %s" % (
        flow.what,
        flow.gap,
        limit,
    )


def restart(tgen, name, daemon):
    """The daemon of the router dies and a new one starts. The start loads the stored
    file over what mgmtd holds, so the configuration is stored first: the routes
    afterwards are those of the tests' configuration, not of the first frr.conf."""
    router = tgen.gears[name]
    before = {vrf: vrf_entry(router, vrf) for vrf in ("default", "T10")}
    kill_router_daemons(tgen, name, [daemon], save_config=True)
    start_router_daemons(tgen, name, [daemon])
    after = {vrf: vrf_entry(router, vrf) for vrf in before}
    assert after == before, "the start of %s changed the configuration of %s" % (
        daemon,
        name,
    )


def links(node, up, *devices):
    for device in devices:
        node.cmd_raises("ip link set %s %s" % (device, "up" if up else "down"))


#
# what the modules check of their firewalls
#


def case_default_route(pair):
    "The default routes name the floating address, the packets take fw1."
    pair.settled()
    expect_flow("fw1")


def measured_move(pair, what, record, event, active, limit, without=(), rest=2):
    """hc sends while event() moves the floating address to active, or back to where it
    was, and rest seconds more. No packet waits longer than limit for an answer."""
    with Flow(what, record) as flow:
        time.sleep(1)
        event()
        pair.settled(active, without)
        time.sleep(rest)
    expect_moved(flow, active, limit)
    expect_flow(active)


def case_handover(pair, record, limit):
    """The standby takes the floating address from a firewall that still answers, so its
    MAC/IP route comes before the one of the old place goes, and gives it back."""
    pair.settled()
    try:
        for active, priority in (("fw2", LOW), ("fw1", PRIORITY["fw1"])):
            measured_move(
                pair,
                "handover to " + active,
                record,
                lambda value=priority: pair.set_priority("fw1", value),
                active,
                limit,
            )
    except BaseException:
        # the cases after this one start with fw1 as the active firewall
        pair.set_priority("fw1", PRIORITY["fw1"])
        raise


def case_prefix_routes_stay(pair):
    """A failover is the move of a MAC/IP route: the default routes are the same before
    and after it, so no VTEP sends them again."""
    pair.settled()
    spine = pair.tgen.gears["spine"]
    before = default_routes(spine)
    # the time of an update is made of two clocks and can differ by a second
    time.sleep(3)
    # hc sends all the time, a leaf looks for a neighbor only when it has a packet for it
    with Flow("handover to fw2 and back"):
        try:
            pair.set_priority("fw1", LOW)
            pair.settled("fw2")
        finally:
            after = default_routes(spine)
            pair.set_priority("fw1", PRIORITY["fw1"])
        pair.settled()
    again = {
        family: sorted(
            vtep
            for vtep, (_, updated) in after[family].items()
            if updated - before[family][vtep][1] > 1
        )
        for family in FAMILIES
    }
    assert again == dict.fromkeys(FAMILIES, []), (
        "VTEPs that sent their default route again: %s" % again
    )


def case_restart(pair, record, name, daemon, limit):
    """A daemon of a router starts again, the packets take fw1 again. fw2 can miss fw1's
    advertisements in between and claim the address too, until fw1 announces it again.
    """
    pair.settled()
    measured_move(
        pair,
        "%s of %s starts again" % (daemon, name),
        record,
        lambda: restart(pair.tgen, name, daemon),
        "fw1",
        limit,
        rest=ANNOUNCED_AGAIN + 2,
    )


def case_outage(pair, record, what, cables, away, back, without=()):
    """The devices of cables, (router, device, ...) each, go down and come up again.
    away and back: the active firewall afterwards and the limit in seconds."""
    pair.settled()

    def _links(up):
        for node, *devices in cables:
            links(pair.tgen.gears[node], up, *devices)

    try:
        measured_move(
            pair, what + " goes", record, lambda: _links(False), *away, without=without
        )
    except BaseException:
        # the cases after this one start with all links
        _links(True)
        raise
    measured_move(pair, what + " comes back", record, lambda: _links(True), *back)
