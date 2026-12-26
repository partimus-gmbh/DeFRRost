# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The fabric of the random EVPN events: the wanted state of a leaf (Leaf) and
the commands and configuration that make it.

Three leaves and a spine that reflects their routes share one underlay
network. Ten bridge domains bd1 to bd10 (VLAN 11 to 20, VNI 101 to 110) and
three tenants: red has an L3VNI alone, blue holds bd1 to bd3 with an anycast
gateway each, green holds bd4 and imports red's routes. leaf1 has one VXLAN
device for every VNI and leaf2 too, leaf3 one per VNI. leaf1 and leaf2 share the
Ethernet segment es1. The hosts are macvlan devices of the node "hosts", on
a trunk to each leaf or on its bond to the segment.

Leaf holds what is configured and what devices there are, apart from each
other: build() makes a leaf without devices into what Leaf says, and each
change of the driver (events.py) goes through the same commands.
"""

import json
import os

from lib import evpn_state, topotest
from lib.evpn_segment import segment_entry, segment_path, type3
from lib.mgmt_edit import SERVICES, VRF_LIST, edits_ok, vrf_xpath
from lib.topolog import logger

CWD = os.path.dirname(os.path.realpath(__file__))
LEAVES = ("leaf1", "leaf2", "leaf3")
SINGLE = "leaf1"
# zebra holds a segment's port down beside a device for one VNI
ON_SEGMENT = ("leaf1", "leaf2")
NUMBER = {"leaf1": 1, "leaf2": 2, "leaf3": 3, "spine": 9}
BDS = tuple(range(1, 11))
TENANTS = ("red", "blue", "green")
VID = dict({n: 10 + n for n in BDS}, red=901, blue=902, green=903)
TABLE = {"red": 1001, "blue": 1002, "green": 1003}
# a VRF the domain moves to in some seeds
SPARE, SPARE_TABLE = "spare", 1009
SYSMAC = ("44:38:39:ff:ff:01", "44:38:39:ff:ff:02")
UPLINK = "%s-eth0"
PORT = "%s-eth1"
MEMBER = "%s-eth2"
SEGMENT = "es1"
# one day: a learned MAC does not age out while the suite runs
AGEING = 24 * 3600 * 100


def loopback(name, second=False):
    return "10.255.%d.%d" % (int(second), NUMBER[name])


def vni_of(seg, other=False):
    "The VNI of a bridge domain or of a tenant, or its other VNI."
    base = 100 + seg if seg in BDS else 5001 + TENANTS.index(seg)
    return base + 1000 * int(other)


def gateways(n, second=False):
    "The anycast gateway addresses of a bridge domain, IPv4 and IPv6."
    if second:
        return "10.1.%d.254" % n, "2001:db8:%d::fe" % n
    return "10.1.%d.1" % n, "2001:db8:%d::1" % n


def gateway_mac(n):
    return "02:aa:00:00:00:%02x" % n


def router_mac(name, tenant):
    return "02:bb:00:00:%02x:%02x" % (NUMBER[name], TENANTS.index(tenant))


class Leaf:
    "What a leaf has: cfg is configured, dev are devices."

    def __init__(self, name):
        self.name = name
        self.single = name in ON_SEGMENT
        self.cfg = {
            "bd": {n: self._bd(n) for n in BDS},
            "l3vni": {t: vni_of(t) for t in TENANTS},
            "net": {t: 1 for t in TENANTS},
            "es": 0 if name in ON_SEGMENT else None,
            # whether a tenant is there, its mode of graceful restart, and
            # the VRF of the domain: default, or one without a neighbor
            "tenant": {t: True for t in TENANTS},
            "mode": {t: None for t in TENANTS},
            "underlay": "default",
        }
        segs = list(BDS) + list(TENANTS)
        self.dev = {
            "vrf": {t: True for t in TENANTS},
            # up, down or None for no device, per VNI or the single one
            "vxlan": {s: "up" for s in (["all"] if self.single else segs)},
            "name": {s: "vx%s" % s for s in (["all"] if self.single else segs)},
            "vni": {s: vni_of(s) for s in segs},
            "mapped": {s: True for s in segs},
            "svi": {s: "up" for s in (1, 2, 3, 4) + TENANTS},
            "master": {1: "blue", 2: "blue", 3: "blue", 4: "green"},
            "second": {n: False for n in (1, 2, 3, 4)},
            "es": "up" if name in ON_SEGMENT else None,
            "local": False,
            "port": "up",
            "spare": False,
        }
        self.dev["master"].update({t: t for t in TENANTS})

    @staticmethod
    def _bd(n):
        tenant = {1: "blue", 2: "blue", 3: "blue", 4: "green"}.get(n)
        return {"vni": vni_of(n), "vrf": tenant, "irb": tenant is not None, "second": 0}

    def copy(self):
        new = Leaf(self.name)
        new.cfg = _copied(self.cfg)
        new.dev = _copied(self.dev)
        return new

    #
    # configuration
    #

    def services(self):
        "The document of /frr-services:services."
        vpls = []
        for n, bd in self.cfg["bd"].items():
            if bd is None:
                continue
            entry = {
                "name": "bd%d" % n,
                "domain": [{"name": "dc", "evpn": {"vni": bd["vni"]}}],
            }
            served = bd["vrf"] and self.cfg["tenant"][bd["vrf"]]
            if served:
                entry["vrf"] = bd["vrf"]
            if served and bd["irb"]:
                sets = [gateways(n)] + ([gateways(n, True)] if bd["second"] else [])
                entry["irb"] = {
                    "unsolicited-neighbor-learning": "enable",
                    "anycast": [
                        {
                            "name": "gw",
                            "mac": gateway_mac(n),
                            "ipv4": [pair[0] for pair in sets],
                            "ipv6": {
                                "link-local": "fe80::1",
                                "address": [pair[1] for pair in sets],
                            },
                        }
                    ],
                }
            vpls.append(entry)
        domain = {
            "name": "dc",
            "transport": {"vxlan": {}},
            "underlay-vrf": self.cfg["underlay"],
            "evpn": {"duplicate-address-detection": {"detect": "disable"}},
        }
        out = {"domain": [domain], "vpls": vpls}
        if self.cfg["es"] is not None:
            entries = self._segment()["frr-services:ethernet-segment"]
            out["ethernet-segment"] = entries
        return out

    def tenant(self, name):
        "The entry of a tenant in /frr-vrf:vrf, None for a tenant that is gone."
        if not self.cfg["tenant"][name]:
            return None
        number = NUMBER[self.name]
        nets = [
            "10.2%d.%d.%d/32" % (TENANTS.index(name), number, i + 1)
            for i in range(self.cfg["net"][name])
        ]
        unicast = {"network": [{"prefix": net} for net in nets]} if nets else {}
        if name == "red":
            unicast["vpn-leaking"] = {
                "export-route-distinguisher": {
                    "ipv4": {"administrator": loopback(self.name), "assigned-number": 1}
                }
            }
        if name == "green":
            # A leaf passes red's routes on in green while its own copy is the
            # best. The copy of leaf1 or leaf2 would lose against the route the
            # other one makes: then either of them may be the one that does it.
            unicast["vpn-leaking"] = {
                "evpn-route-next-hop": "direct",
                "import-route-map": "OWN_COPY",
            }
            if self.cfg["tenant"]["red"]:
                unicast["vpn-leaking"]["import-from-instance"] = [{"instance": "red"}]
        entry = {
            "name": name,
            "type": "tenant",
            "frr-bgp:bgp": {
                "autonomous-system": 65000,
                "router-id": loopback(self.name),
                "network-requires-rib-route": False,
                "address-family": {"ipv4-unicast": unicast},
            },
        }
        if self.cfg["mode"][name]:
            mode = {"mode": self.cfg["mode"][name]}
            entry["frr-bgp:bgp"]["graceful-restart"] = mode
        if self.cfg["l3vni"][name]:
            entry["frr-services:l3vpn"] = {
                "domain": [
                    {
                        "name": "dc",
                        "evpn": {
                            "l3vni": self.cfg["l3vni"][name],
                            "ip-prefix-routes": {"ipv4": {"advertise": "enable"}},
                        },
                    }
                ]
            }
        return entry

    def edits(self, old=None):
        """The edits of one commit that make the configuration old (a Leaf,
        None for any) into this one."""
        out = []
        for name in TENANTS:
            entry = self.tenant(name)
            if old is not None and old.tenant(name) == entry:
                continue
            document = {VRF_LIST: [entry]} if entry else None
            out.append(("replace" if entry else "remove", vrf_xpath(name), document))
        before = old.cfg["underlay"] if old else "default"
        if before != self.cfg["underlay"]:
            out += self.underlay_edits()
        if old is None or old.services() != self.services():
            document = {"frr-services:services": self.services()}
            out.append(("replace", SERVICES, document))
        return out

    def underlay_edits(self):
        "The edits, beside the domain's own, that move the domain between VRFs."
        family = vrf_xpath(
            "default",
            "/frr-bgp:bgp/neighbor[address='10.255.0.9']/address-family/l2vpn-evpn",
        )
        if self.cfg["underlay"] == "default":
            enable = {"frr-bgp:l2vpn-evpn": {"admin-state": "enable"}}
            return [("replace", family, enable), ("remove", vrf_xpath(SPARE), None)]
        spare = {
            "name": SPARE,
            "type": "underlay",
            "frr-bgp:bgp": {
                "autonomous-system": 65000,
                "router-id": loopback(self.name),
            },
        }
        return [
            ("remove", family, None),
            ("replace", vrf_xpath(SPARE), {VRF_LIST: [spare]}),
        ]

    def _segment(self):
        "The document of the entry of the leaf's segment."
        return segment_entry(SEGMENT, type3(SYSMAC[self.cfg["es"]], 1))

    def segment_edit(self):
        "The edit that gives the leaf its segment, or none, and nothing else."
        path = segment_path(SEGMENT)
        if self.cfg["es"] is None:
            return [("remove", path, None)]
        return [("replace", path, self._segment())]

    #
    # devices: each function answers the commands of one change
    #

    def local(self):
        return loopback(self.name, self.dev["local"])

    def _device_mac(self, seg):
        "A MAC of its own that a device made again has too."
        return "02:ff:00:%02x:%02x:%02x" % (
            (NUMBER[self.name],) + divmod(VID.get(seg, 0), 256)
        )

    def _port(self, dev):
        return [
            "ip link set %s master br0 addrgenmode none" % dev,
            "bridge link set dev %s neigh_suppress on learning off" % dev,
            "bridge vlan del vid 1 dev %s" % dev,
        ]

    def vxlan_add(self, seg):
        "The VXLAN device of seg, or the single one with its VNIs."
        name, state = self.dev["name"][seg], self.dev["vxlan"][seg]
        if state is None:
            return []
        out = ["ip link add %s type vxlan" % name]
        out[0] += " external" if self.single else " id %d" % self.dev["vni"][seg]
        out[0] += " dstport 4789 local %s nolearning" % self.local()
        out.append("ip link set %s address %s" % (name, self._device_mac(seg)))
        out += self._port(name)
        if self.single:
            out.append("bridge link set dev %s vlan_tunnel on" % name)
            for one, mapped in self.dev["mapped"].items():
                out += self.map_add(one) if mapped else []
        else:
            out.append("bridge vlan add vid %d dev %s pvid untagged" % (VID[seg], name))
        return out + ["ip link set %s %s" % (name, state)]

    def map_add(self, seg):
        "The VNI of seg on the single VXLAN device."
        name = self.dev["name"]["all"]
        return [
            "bridge vlan add vid %d dev %s" % (VID[seg], name),
            "bridge vlan add vid %d dev %s tunnel_info id %d"
            % (VID[seg], name, self.dev["vni"][seg]),
        ]

    def map_del(self, seg):
        name = self.dev["name"]["all"]
        return [
            "bridge vlan del vid %d dev %s tunnel_info id %d"
            % (VID[seg], name, self.dev["vni"][seg]),
            "bridge vlan del vid %d dev %s" % (VID[seg], name),
        ]

    def _mac(self, seg):
        return gateway_mac(seg) if seg in BDS else router_mac(self.name, seg)

    def svi_add(self, seg):
        "The VLAN device of seg with its addresses."
        state = self.dev["svi"].get(seg)
        if state is None:
            return []
        dev, vid = "vlan%d" % VID[seg], VID[seg]
        out = [
            "ip link add link br0 name %s type vlan id %d" % (dev, vid),
            "ip link set %s address %s addrgenmode none" % (dev, self._mac(seg)),
        ]
        out += self.svi_master(seg)
        out += ["sysctl -qw net.ipv4.conf.%s.arp_ignore=1" % dev]
        # a neighbor the kernel learned stays as long as the suite runs
        out += [
            "sysctl -qw net.%s.neigh.%s.gc_stale_time=86400" % (family, dev)
            for family in ("ipv4", "ipv6")
        ]
        # it asks a host 1 s after the host's word, not 5 s
        out += [
            "sysctl -qw net.%s.neigh.%s.delay_first_probe_time=1" % (family, dev)
            for family in ("ipv4", "ipv6")
        ]
        if seg in BDS:
            pairs = [gateways(seg)] + ([gateways(seg, True)] * self.dev["second"][seg])
            for ip4, ip6 in pairs:
                out += self.address(seg, "add", ip4, ip6)
        return (
            out
            + [
                "ip link set %s %s" % (dev, state),
                "bridge fdb replace %s dev br0 vlan %d self local"
                % (self._mac(seg), vid),
            ]
            + self.link_local(seg)
        )

    def link_local(self, seg):
        """The link-local address of a gateway: the kernel takes it away when
        the device goes down, also with keep_addr_on_down."""
        if seg not in BDS or self.dev["svi"].get(seg) != "up":
            return []
        return ["ip addr replace fe80::1/64 dev vlan%d nodad" % VID[seg]]

    def svi_del(self, seg):
        return [
            "ip link del vlan%d" % VID[seg],
            "bridge fdb del %s dev br0 vlan %d self local || true"
            % (self._mac(seg), VID[seg]),
        ]

    def svi_master(self, seg):
        "The VRF of a VLAN device, as far as there is the VRF's device."
        vrf = self.dev["master"].get(seg)
        if vrf and self.dev["vrf"][vrf]:
            out = ["ip link set vlan%d master %s" % (VID[seg], vrf)]
        else:
            out = ["ip link set vlan%d nomaster" % VID[seg]]
        return out + self.link_local(seg)

    def address(self, seg, op, ip4, ip6):
        dev = "vlan%d" % VID[seg]
        return [
            "ip addr %s %s/24 dev %s" % (op, ip4, dev),
            "ip addr %s %s/64 dev %s%s"
            % (op, ip6, dev, " nodad" if op == "add" else ""),
        ]

    def vrf_add(self, tenant):
        out = self.vrf_add_bare(tenant)
        for seg, master in self.dev["master"].items():
            if master == tenant and self.dev["svi"].get(seg):
                out += self.svi_master(seg)
        return out

    def segment_add(self):
        "The bond of the Ethernet segment, a trunk port of the bridge."
        state, member = self.dev["es"], MEMBER % self.name
        if state is None:
            return []
        return [
            "ip link add %s type bond mode active-backup miimon 100" % SEGMENT,
            "ip link set %s address 02:ee:00:00:00:%02x" % (SEGMENT, NUMBER[self.name]),
            "ip link set %s down" % member,
            "ip link set %s master %s" % (member, SEGMENT),
            "ip link set %s up" % member,
            "ip link set %s master br0 addrgenmode none" % SEGMENT,
            "bridge vlan del vid 1 dev %s" % SEGMENT,
            "bridge vlan add vid %d-%d dev %s" % (VID[1], VID[10], SEGMENT),
            "ip link set %s %s" % (SEGMENT, state),
        ]

    def build(self):
        "The commands that make every device of the leaf."
        port = PORT % self.name
        out = [
            "ip link add br0 type bridge vlan_filtering 1 stp_state 0 mcast_snooping 0",
            "ip link set br0 type bridge ageing_time %d" % AGEING,
            "ip link set br0 address 02:cc:00:00:00:%02x addrgenmode none"
            % NUMBER[self.name],
            "ip link set br0 up",
            "ip link set %s master br0 addrgenmode none" % port,
            "bridge vlan del vid 1 dev %s" % port,
            "bridge vlan add vid %d-%d dev %s" % (VID[1], VID[10], port),
            "ip link set %s up" % port,
        ]
        out += self.spare_add() if self.dev["spare"] else []
        for vid in VID.values():
            out.append("bridge vlan add vid %d dev br0 self" % vid)
        for tenant, there in self.dev["vrf"].items():
            out += self.vrf_add_bare(tenant) if there else []
        for seg in self.dev["vxlan"]:
            out += self.vxlan_add(seg)
        for seg in self.dev["svi"]:
            out += self.svi_add(seg)
        return out + self.segment_add()

    @staticmethod
    def spare_add():
        return [
            "ip link add %s type vrf table %d" % (SPARE, SPARE_TABLE),
            "ip link set %s up" % SPARE,
        ]

    @staticmethod
    def vrf_add_bare(tenant):
        return [
            "ip link add %s address 02:ab:00:00:00:%02x type vrf table %d"
            % (tenant, TENANTS.index(tenant), TABLE[tenant]),
            "ip link set %s up" % tenant,
        ]


def _copied(value):
    if isinstance(value, dict):
        return {k: _copied(v) for k, v in value.items()}
    return value


# A leaf without its devices and without what zebra left in the kernel.
TEAR_DOWN = """
for dev in $(ip -o link show type vlan | sed -n 's/^[0-9]*: \\([^@:]*\\).*/\\1/p') \
	$(ip -o link show type vxlan | sed -n 's/^[0-9]*: \\([^@:]*\\).*/\\1/p') \
	$(ip -o link show type bond | sed -n 's/^[0-9]*: \\([^@:]*\\).*/\\1/p') \
	$(ip -o link show type vrf | sed -n 's/^[0-9]*: \\([^@:]*\\).*/\\1/p') br0; do
	ip link del $dev 2> /dev/null
done
ip route flush proto bgp; ip route flush proto static; ip route flush proto zebra
ip -6 route flush proto bgp; ip -6 route flush proto static
ip nexthop flush > /dev/null 2>&1
true
"""

SYSCTLS = (
    "net.ipv4.ip_forward=1",
    "net.ipv6.conf.all.forwarding=1",
    "net.ipv6.conf.all.keep_addr_on_down=1",
    "net.ipv6.conf.default.keep_addr_on_down=1",
    "net.ipv4.conf.all.arp_announce=2",
)


def shell_all(node, commands):
    "Run commands in one shell on node: each must succeed."
    if commands:
        node.cmd_raises("set -e\n" + "\n".join(commands))


def build_topo(tgen):
    "The underlay network of the leaves and the spine, and the hosts' links."
    switch = tgen.add_switch("s1")
    for name in LEAVES + ("spine",):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name], nodeif=UPLINK % name)
    tgen.add_host("hosts", "192.0.2.1/32", "dev a1")
    hosts = tgen.gears["hosts"]
    for name in LEAVES:
        tgen.add_link(tgen.gears[name], hosts, PORT % name, "a%d" % NUMBER[name])
    for name in ON_SEGMENT:
        tgen.add_link(tgen.gears[name], hosts, MEMBER % name, "m%d" % NUMBER[name])


#
# hosts
#

# host -> (bridge domain, where it starts): a1 to a3 are the ports of the
# leaves, bonded is the bond to the segment
HOSTS = {
    0: (1, "a1"),
    1: (1, "bonded"),
    2: (1, "a3"),
    3: (2, "a2"),
    4: (2, "a3"),
    5: (3, "bonded"),
    6: (4, "a1"),
    7: (4, "a2"),
    8: (4, "a3"),
    9: (5, "a1"),
    10: (5, "a3"),
    11: (6, "bonded"),
    12: (6, "a2"),
    13: (7, "a1"),
    14: (8, "a3"),
    15: (9, "a2"),
}
PLACES = ("a1", "a2", "a3", "bonded")


def host_mac(host):
    return "02:00:00:00:01:%02x" % host


def host_ips(host):
    n = HOSTS[host][0]
    return "10.1.%d.%d" % (n, 100 + host), "2001:db8:%d::%x" % (n, 0x100 + host)


def _written(row):
    """Whether a neighbor or FDB row of iproute2's JSON was written: not learned
    by the kernel, which lets go what it learned."""
    state = row.get("state", "")
    states = state if isinstance(state, list) else [state]
    return (
        "extern_learn" in row
        or "extern_learn" in row.get("flags", [])
        or row.get("protocol") == "zebra"
        or bool({"static", "permanent", "NOARP", "PERMANENT"}.intersection(states))
    )


class Hosts:
    "The hosts of the fabric and where they are."

    def __init__(self, tgen, leaves):
        self.tgen = tgen
        # name -> Leaf: what each leaf has
        self.leaves = leaves
        self.node = tgen.gears["hosts"]
        self.at = {}
        # host -> where it was when it went
        self.gone = {}

    def setup(self):
        "The trunks and the bond of the node, every VLAN on each."
        out = [
            "sysctl -qw net.ipv4.conf.all.arp_ignore=1",
            "sysctl -qw net.ipv4.conf.all.arp_announce=2",
            # as with LACP the hosts hear what comes on either link
            "ip link add bonded type bond mode active-backup miimon 100"
            " all_slaves_active 1",
            "ip link set bonded address 02:dd:00:00:00:01 addrgenmode none",
        ]
        for member in ("m1", "m2"):
            out += [
                "ip link set %s down" % member,
                "ip link set %s master bonded" % member,
                "ip link set %s up" % member,
            ]
        for place in PLACES:
            out.append("sysctl -qw net.ipv6.conf.%s.disable_ipv6=1" % place)
            out.append("ip link set %s up" % place)
            for n in BDS:
                dev = "%sv%d" % (place, VID[n])
                out += [
                    "ip link add link %s name %s type vlan id %d"
                    % (place, dev, VID[n]),
                    "sysctl -qw net.ipv6.conf.%s.disable_ipv6=1" % dev,
                    "ip link set %s up" % dev,
                ]
        shell_all(self.node, out)

    def go(self, host):
        """The host is gone: the leaves forget it as they do when its
        entries age out."""
        place = self.at.pop(host, None)
        if place is None:
            return
        shell_all(self.node, ["ip link del h%d" % host])
        self.gone[host] = place
        self.forget(host, place)

    def forget_gone(self):
        """Once more for every host that is gone: a leaf of the segment puts an
        entry back while it has the other leaf's route for it."""
        for host, place in self.gone.items():
            self.forget(host, place)

    def behind(self, name):
        "The hosts behind the leaf name now."
        places = ["a%d" % NUMBER[name]]
        if name in self.links():
            places.append("bonded")
        return {host for host, place in self.at.items() if place in places}

    def forget_moved(self):
        """What a leaf's kernel learned of a host that is behind another one ages
        out there: a leaf whose own port, segment or VXLAN device was down when
        the host moved did not hear of it. A row that zebra wrote never ages, it
        stays and is compared."""
        for name in LEAVES:
            hosts = set(self.at) - self.behind(name)
            macs = {host_mac(host) for host in hosts}
            addresses = {ip for host in hosts for ip in host_ips(host)}
            router = self.tgen.gears[name]
            lines = []
            for row in evpn_state.shell(router, "ip -j neigh show"):
                if row["dst"] in addresses and not _written(row):
                    lines.append("ip neigh del %s dev %s" % (row["dst"], row["dev"]))
            for row in evpn_state.shell(router, "bridge -j fdb show"):
                port = row["ifname"] in (PORT % name, SEGMENT)
                if port and "vlan" in row and row["mac"] in macs and not _written(row):
                    line = "bridge fdb del %s dev %s vlan %d master"
                    lines.append(line % (row["mac"], row["ifname"], row["vlan"]))
            if lines:
                logger.info("%s forgets: %s", name, "; ".join(lines))
                # one can end by itself before its turn
                router.cmd("\n".join(lines))

    def forget(self, host, place):
        "The entries of a host that was at place age out."
        vid = VID[HOSTS[host][0]]
        for name in ON_SEGMENT if place == "bonded" else ("leaf" + place[1],):
            port = SEGMENT if place == "bonded" else PORT % name
            lines = ["ip neigh del %s dev vlan%d" % (ip, vid) for ip in host_ips(host)]
            lines.append(
                "bridge fdb del %s dev %s vlan %d master" % (host_mac(host), port, vid)
            )
            self.tgen.gears[name].cmd("\n".join(lines))

    def come(self, host, place):
        """The host comes, or moves without a word to where it was: it says
        so itself there."""
        if self.at.get(host) == place:
            return
        out = ["ip link del h%d" % host] if host in self.at else []
        dev = "h%d" % host
        ip4, ip6 = host_ips(host)
        n = HOSTS[host][0]
        out += [
            "ip link add link %sv%d name %s type macvlan mode bridge"
            % (place, VID[n], dev),
            "ip link set %s address %s addrgenmode none" % (dev, host_mac(host)),
            "ip link set %s up" % dev,
            "ip addr add %s/24 dev %s" % (ip4, dev),
            "ip addr add %s/64 dev %s nodad" % (ip6, dev),
        ]
        shell_all(self.node, out)
        self.gone.pop(host, None)
        self.at[host] = place
        self.announce([host])

    def announce(self, hosts=None):
        """The hosts named, or every one, say where they are: those behind the
        segment to each of its leaves, whichever link their bond used. Every
        host stays on the link to a leaf until that leaf has its answers."""
        rows = []
        for host in sorted(self.at if hosts is None else hosts):
            n = HOSTS[host][0]
            gw4, gw6 = gateways(n) if n <= 4 else (None, None)
            ip4, ip6 = host_ips(host)
            rows.append(["h%d" % host, host_mac(host), ip4, gw4, ip6, gw6])
        if not rows:
            return
        for leaf in self.links() if hosts is None else (None,):
            if leaf:
                self.listens(leaf)
            self.node.cmd_raises(
                "python3 %s '%s'" % (os.path.join(CWD, "announce.py"), json.dumps(rows))
            )
            if leaf:
                self.heard()

    def asked(self):
        """The neighbor entries of the hosts behind the segment that a leaf still
        asks for an answer."""
        there = {
            ip
            for host, place in self.at.items()
            if place == "bonded"
            for ip in host_ips(host)
        }
        asking = {"DELAY", "PROBE", "INCOMPLETE"}
        out = []
        for leaf in self.links():
            for line in self.tgen.gears[leaf].cmd("ip neigh show").splitlines():
                words = line.split()
                # iproute2 shows zebra's own entries whatever state it is asked for
                if words[0] in there and asking.intersection(words):
                    out.append("%s: %s" % (leaf, line))
        return out

    def heard(self):
        """No leaf of the segment waits for an answer of a host. The hosts answer
        on the link their bond uses: the one of a leaf that asked goes to the
        other leaf once the bond has changed its link, and is lost where that one
        does not serve the bridge domain."""
        looks = []

        def _none():
            looks.append(self.asked())
            return [] if looks[-2:] == [[], []] else looks[-1] or ["one look"]

        _, left = topotest.run_and_expect(_none, [], count=60, wait=0.5)
        assert not left, "a leaf still asks for hosts: %s" % left

    def links(self):
        """The leaves whose bond of the segment is up: with LACP the hosts use
        no link to another one."""
        return [leaf for leaf in ON_SEGMENT if self.leaves[leaf].dev["es"] == "up"]

    def leave_dead_link(self):
        "The hosts' bond uses a link to a leaf whose bond is up."
        for leaf in self.links():
            self.listens(leaf)

    def listens(self, leaf):
        "The hosts' bond uses its link to leaf, if that one is up."
        line = "ip link set bonded type bond active_slave m%d"
        self.node.cmd(line % NUMBER[leaf])

    def reset(self):
        "Every host where it starts, silent until announce()."
        for host in list(self.at):
            self.go(host)
        for host, (_, place) in HOSTS.items():
            self.come(host, place)


def push(router, leaf, old=None):
    "Commit the configuration of leaf, in one commit."
    edits = leaf.edits(old)
    if edits:
        edits_ok(router, edits)
