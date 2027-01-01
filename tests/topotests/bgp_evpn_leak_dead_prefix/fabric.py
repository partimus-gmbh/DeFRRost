# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The fabric of the suite bgp_evpn_leak_dead_prefix, and what its cases do with it.

Four leaves and one node that connects them are on one network. A pair is two
tenants s<n> and t<n> with an L3VNI each. Both leaf1 and leaf2 have both tenants,
which import from each other. leaf3 has s<n> alone, and in it a prefix of each
family, the prefix of the pair. Each pair differs from the pair "unset" in what
PAIRS says. All pairs lose their prefix at the same time, and watch() looks at
the tables of all leaves from then on.

A leaf has a host in s<n>, or in t<n> if it has not the other: a veth whose other
end is in a VRF of its own, h<n>, so that its address is not one of the tenant.

How the leaves hear each other's EVPN routes is the fabric's kind:

  mesh       iBGP between every two leaves
  reflector  iBGP to a route reflector
  ebgp       every leaf has an AS of its own, eBGP to a spine
  own-as     the same, and every node takes routes with its own AS (allow-own-as)
  one-as     all leaves have one AS, eBGP to a spine, and take routes with it

Which tenants have a domain id of D-PATH (RFC 10039) is the fabric's as well, see
IDS. An id is that of the tenant on all leaves that have one.
"""

import json
import os
import time

from lib import topotest
from lib.mgmt_edit import edits_ok, vrf_xpath

LEAVES = ("leaf1", "leaf2", "leaf3", "leaf4")
MIDDLE = "middle"
ADDRESS = {leaf: "10.0.0.%d" % n for n, leaf in enumerate(LEAVES, 1)}
ADDRESS[MIDDLE] = "10.0.0.9"
BOTH = {"leaf1": "disable", "leaf2": "disable"}
NOWHERE = {leaf: "disable" for leaf in LEAVES}
CROSSED = {"leaf1": "t", "leaf2": "s"}
# leaf4 has t alone and no leak: what it has of s comes from the border leaves
BORDERS = {"leaf1": "st", "leaf2": "st", "leaf3": "s", "leaf4": "t"}
EVERYWHERE = {"leaf1": "st", "leaf2": "st", "leaf3": "st"}
BORDER = {"leaf1": "st", "leaf3": "s", "leaf4": "t"}
FAMILIES = ("ipv4", "ipv6")
AS = 65000
OTHER_AS = 65100
TENANT_AS = 65010
OWN_ASES = {"s": TENANT_AS, "t": OTHER_AS}
OWN_AS_TAKEN = 3
# all tenants, those on the leaves that leak alone, those of leaf1 alone, or all by
# the L3VNI
IDS = ("all", "leaking", "leaf1", "auto")

# What a pair has other than the defaults: the tenants of each leaf, the setting
# readvertise-evpn-routes of a leaf (unset without one), which tenants import on a
# leaf with both (each from the other), the places that the prefix does not reach, the
# way they import, the AS of a tenant that has not the AS of its leaf, the leaf
# that has the prefix and the protocol it has it from, and gateway-ip of the IP
# prefix routes, under which every path of a prefix is announced and not the best
# one alone.
DEFAULTS = {
    "tenants": {"leaf1": "st", "leaf2": "st", "leaf3": "s"},
    "readvertise": {},
    "imports": {},
    "without": (),
    "way": "name",
    "next_hop": None,
    "as": {},
    "origin": "leaf3",
    "source": "connected",
    "gateway_ip": None,
    "customers": {},
    "customer_as": None,
    "longer": "",
    "best_path": None,
    "maximum_paths": None,
    "origin_of_t": None,
    "lower": False,
}
PAIRS = {
    "unset": {},
    "enable": {"readvertise": {"leaf1": "enable", "leaf2": "enable"}},
    "disable": {"readvertise": BOTH},
    "disable-leaf1": {"readvertise": {"leaf1": "disable"}},
    "one-way": {"imports": {"leaf1": "t", "leaf2": "t"}},
    "crossed": {"imports": CROSSED},
    "crossed-disable": {
        "imports": CROSSED,
        "readvertise": BOTH,
        "without": (("leaf2", "t"),),
    },
    "crossed-disable-leaf1": {
        "imports": CROSSED,
        "readvertise": {"leaf1": "disable"},
        "without": (("leaf2", "t"),),
    },
    "crossed-disable-leaf2": {
        "imports": CROSSED,
        "readvertise": {"leaf2": "disable"},
    },
    "border": {"tenants": BORDER},
    "border-disable": {
        "tenants": BORDER,
        "readvertise": BOTH,
        "without": (("leaf4", "t"),),
    },
    "borders": {"tenants": BORDERS},
    "borders-disable": {
        "tenants": BORDERS,
        "readvertise": BOTH,
        "without": (("leaf4", "t"),),
    },
    "borders-disable-leaf1": {
        "tenants": BORDERS,
        "readvertise": {"leaf1": "disable"},
    },
    "two-as": {"as": {"t": OTHER_AS}},
    "crossed-two-as": {"as": {"t": OTHER_AS}, "imports": CROSSED},
    "borders-two-as": {"as": {"t": OTHER_AS}, "tenants": BORDERS},
    # an AS for each tenant that is not the fabric's
    "own-ases": {"as": OWN_ASES},
    "crossed-own-ases": {"as": OWN_ASES, "imports": CROSSED},
    "borders-own-ases": {"as": OWN_ASES, "tenants": BORDERS},
    "direct-own-ases": {"as": OWN_ASES, "next_hop": "direct"},
    "everywhere-own-ases": {"as": OWN_ASES, "tenants": EVERYWHERE},
    # s and t have one AS, the route has it: no leaf leaks from the one to the other
    "tenant-as": {
        "as": {"s": TENANT_AS, "t": TENANT_AS},
        "without": (("leaf1", "t"), ("leaf2", "t")),
    },
    "static": {"source": "static"},
    "direct": {"next_hop": "direct"},
    "vpn-targets": {"way": "vpn"},
    "evpn-targets": {"way": "evpn"},
    "everywhere": {"tenants": EVERYWHERE},
    "everywhere-disable": {"tenants": EVERYWHERE, "readvertise": NOWHERE},
    "direct-two-as": {"as": {"t": OTHER_AS}, "next_hop": "direct"},
    "everywhere-two-as": {"tenants": EVERYWHERE, "as": {"t": OTHER_AS}},
    "everywhere-gateway-ip": {"tenants": EVERYWHERE, "gateway_ip": "enable"},
    "at-leaf1": {"origin": "leaf1"},
    "at-leaf2": {"origin": "leaf2"},
    "at-leaf2-crossed": {"origin": "leaf2", "imports": CROSSED},
    "at-leaf2-crossed-two-as": {
        "origin": "leaf2",
        "imports": CROSSED,
        "as": {"t": OTHER_AS},
    },
    "at-leaf2-crossed-disable": {
        "origin": "leaf2",
        "imports": CROSSED,
        "readvertise": BOTH,
        "without": (("leaf2", "t"),),
    },
    "at-leaf2-gateway-ip": {"origin": "leaf2", "gateway_ip": "enable"},
    # between eBGP routes not the one that came first
    "everywhere-router-id": {
        "tenants": EVERYWHERE,
        "best_path": {"compare-router-id": True},
    },
    "at-leaf1-disable": {"origin": "leaf1", "readvertise": BOTH},
    "at-leaf2-disable": {"origin": "leaf2", "readvertise": BOTH},
}
# The pairs of customers.py: each tenant has the prefix from a router of a customer.
CUSTOMERS = {"origin": None, "as": OWN_ASES}
ONE_LEAF = dict(CUSTOMERS, customers={"s": "leaf1", "t": "leaf1"})
TWO_LEAVES = dict(CUSTOMERS, customers={"s": "leaf1", "t": "leaf2"})
TWO = {"leaf1": "st", "leaf2": "st"}
ONE_AS = 64601
ANY_AS = {"multipath": {"allow-different-neighbor-as": True}}
IMPORTED = {"use-imported-attributes": True}
CUSTOMER_PAIRS = {
    "one-leaf": dict(ONE_LEAF, tenants=TWO),
    "one-leaf-third": dict(ONE_LEAF, tenants=EVERYWHERE),
    "two-leaves": dict(TWO_LEAVES, tenants=TWO),
    "two-leaves-third": dict(TWO_LEAVES, tenants=EVERYWHERE),
    "one-leaf-direct": dict(ONE_LEAF, tenants=TWO, next_hop="direct"),
    "one-leaf-third-direct": dict(ONE_LEAF, tenants=EVERYWHERE, next_hop="direct"),
    "two-leaves-direct": dict(TWO_LEAVES, tenants=TWO, next_hop="direct"),
    "two-leaves-third-direct": dict(TWO_LEAVES, tenants=EVERYWHERE, next_hop="direct"),
    "one-leaf-third-one-path": dict(ONE_LEAF, tenants=EVERYWHERE, maximum_paths=1),
    # one AS for both customer routers
    "one-leaf-third-one-as": dict(ONE_LEAF, tenants=EVERYWHERE, customer_as=ONE_AS),
    "one-leaf-third-one-as-direct": dict(
        ONE_LEAF, tenants=EVERYWHERE, customer_as=ONE_AS, next_hop="direct"
    ),
    "two-leaves-third-one-as": dict(TWO_LEAVES, tenants=EVERYWHERE, customer_as=ONE_AS),
    # paths of different neighbor ASes share the load
    "one-leaf-third-any-as": dict(ONE_LEAF, tenants=EVERYWHERE, best_path=ANY_AS),
    "two-leaves-third-any-as": dict(TWO_LEAVES, tenants=EVERYWHERE, best_path=ANY_AS),
    "two-leaves-third-any-as-direct": dict(
        TWO_LEAVES, tenants=EVERYWHERE, best_path=ANY_AS, next_hop="direct"
    ),
    "two-leaves-third-any-as-imported": dict(
        TWO_LEAVES, tenants=EVERYWHERE, best_path=dict(ANY_AS, **IMPORTED)
    ),
    # a leaked route is compared with the AS of the other tenant in its path
    "one-leaf-third-imported": dict(
        ONE_LEAF, tenants=EVERYWHERE, customer_as=ONE_AS, best_path=IMPORTED
    ),
    "two-leaves-third-imported": dict(
        TWO_LEAVES, tenants=EVERYWHERE, customer_as=ONE_AS, best_path=IMPORTED
    ),
    # one AS for both customer routers, and the one of s makes its path longer by one
    "one-leaf-third-longer": dict(
        ONE_LEAF, tenants=EVERYWHERE, customer_as=ONE_AS, longer="s"
    ),
}
# The same with gateway-ip, where each path of a prefix is announced: only with ids.
GATEWAY = {"gateway_ip": "enable"}
GATEWAY_PAIRS = {
    "one-leaf-third-gateway-ip": dict(ONE_LEAF, tenants=EVERYWHERE, **GATEWAY),
    "two-leaves-gateway-ip": dict(TWO_LEAVES, tenants=TWO, **GATEWAY),
    "two-leaves-third-gateway-ip": dict(TWO_LEAVES, tenants=EVERYWHERE, **GATEWAY),
    "two-leaves-third-gateway-ip-one-as": dict(
        TWO_LEAVES, tenants=EVERYWHERE, customer_as=ONE_AS, **GATEWAY
    ),
    "two-leaves-third-gateway-ip-direct": dict(
        TWO_LEAVES, tenants=EVERYWHERE, next_hop="direct", **GATEWAY
    ),
}
# A prefix that both tenants have, by routes that differ in nothing but the place, or
# in one step of the selection. lower: every leak gives local-preference 50.
LOWER = "LOWER"
ORDER_PAIRS = {
    # s has it at leaf3, t at leaf4, which comes behind by its router ID
    "both-have-it": {"tenants": BORDERS, "origin_of_t": "leaf4"},
    "both-have-it-lower": {"tenants": BORDERS, "origin_of_t": "leaf4", "lower": True},
    # the AS path of the customer's router of s is the longer one
    "s-has-it-longer": dict(
        ONE_LEAF, tenants=EVERYWHERE, customer_as=ONE_AS, longer="s"
    ),
    "s-has-it-longer-lower": dict(
        ONE_LEAF, tenants=EVERYWHERE, customer_as=ONE_AS, longer="s", lower=True
    ),
    # MED is compared: one AS for both customer routers, none of the tenants in the path
    "one-as-lower": dict(
        TWO_LEAVES, **{"tenants": TWO, "as": {}, "customer_as": ONE_AS, "lower": True}
    ),
}
# a tenant with an id does not leak by the VPN table
ID_PAIRS = tuple(pair for pair in PAIRS if PAIRS[pair].get("way") != "vpn")
ALL_PAIRS = dict(PAIRS, **CUSTOMER_PAIRS, **GATEWAY_PAIRS, **ORDER_PAIRS)
NUMBER = {name: n for n, name in enumerate(ALL_PAIRS, 1)}


def setting(pair, key):
    return ALL_PAIRS[pair].get(key, DEFAULTS[key])


def vrf(pair, side):
    return "%s%d" % (side, NUMBER[pair])


def vni(pair, side):
    return 4000 + 10 * NUMBER[pair] + "st".index(side)


def prefix(pair, family):
    n = 100 + NUMBER[pair]
    return "10.%d.9.0/24" % n if family == "ipv4" else "2001:db8:%d:9::/64" % n


def inside(pair, family):
    "The address of the prefix that a packet goes to."
    return prefix(pair, family).split("/")[0].replace("9.0", "9.1").replace("::", "::1")


def lan(pair, leaf, family, host=1):
    n, k = 100 + NUMBER[pair], LEAVES.index(leaf) + 1
    if family == "ipv4":
        return "10.%d.%d.%d" % (n, k, host)
    return "2001:db8:%d:%d::%d" % (n, k, host)


def lan_prefix(pair, leaf, family):
    if family == "ipv4":
        return lan(pair, leaf, family, 0) + "/24"
    return lan(pair, leaf, family)[:-1] + "/64"


def sides(pair, leaf):
    "The tenants of pair on leaf."
    return setting(pair, "tenants").get(leaf, "")


def host_side(pair, leaf):
    "The tenant that the host behind leaf is in, None without one."
    return next(iter(sides(pair, leaf)), None)


class Fabric:
    def __init__(self, kind, pairs=tuple(PAIRS), ids=None):
        self.kind = kind
        self.ids = ids
        self.pairs = tuple(pairs)
        self.external = kind in ("ebgp", "own-as", "one-as")
        self.nodes = LEAVES + (() if kind == "mesh" else (MIDDLE,))

    #
    # configuration
    #

    def number(self, node):
        "The AS of node."
        if not self.external or node == MIDDLE:
            return AS
        return AS + 1 + (0 if self.kind == "one-as" else LEAVES.index(node))

    def default_bgp(self, node):
        if self.kind == "mesh" or node == MIDDLE:
            others = [leaf for leaf in LEAVES if leaf != node]
        else:
            others = [MIDDLE]
        evpn = {"admin-state": "enable"}
        if self.kind == "reflector" and node == MIDDLE:
            evpn["route-reflector-client"] = True
        if self.kind == "own-as" or self.kind == "one-as" and node != MIDDLE:
            evpn["allow-own-as"] = OWN_AS_TAKEN
        kind = "external" if self.external else "internal"
        return {
            "autonomous-system": self.number(node),
            "router-id": ADDRESS[node],
            "ebgp-requires-policy": False,
            "neighbor-defaults": {
                "timers": {"keepalive": 3, "holdtime": 9, "connect-retry": 1},
                "address-family": {"ipv4-unicast": {"admin-state": "disable"}},
            },
            "neighbor": [
                {
                    "address": ADDRESS[other],
                    "remote-as": kind,
                    "address-family": {"l2vpn-evpn": evpn},
                }
                for other in others
            ],
        }

    def leaking(self, pair, side, leaf, family):
        "The container vpn-leaking of a family of a tenant."
        way = setting(pair, "way")
        if way == "evpn" or len(sides(pair, leaf)) < 2:
            return {}
        other = "t" if side == "s" else "s"
        imports = setting(pair, "imports").get(leaf, "st")
        out = {}
        if other in imports:
            # the other one takes this one's routes
            out["export-route-distinguisher"] = {
                "ipv4": {
                    "administrator": ADDRESS[leaf],
                    "assigned-number": vni(pair, side) + 1000 * FAMILIES.index(family),
                }
            }
        if way == "name":
            if side in imports:
                entry = {"instance": vrf(pair, other)}
                if setting(pair, "next_hop"):
                    entry["evpn-route-next-hop"] = setting(pair, "next_hop")
                out["import-from-instance"] = [entry]
                if setting(pair, "lower"):
                    out["import-policy"] = [LOWER]
            return out

        def target(tenant):
            return {
                "as2": [{"global-admin": AS, "local-admin": 9000 + vni(pair, tenant)}]
            }

        if other in imports:
            out["export-to-vpn"] = True
            out["export-label"] = "auto"
            out["export-route-target"] = target(side)
        if side in imports:
            out["import-from-vpn"] = True
            out["import-route-target"] = target(other)
        return out

    def domain(self, pair, side, leaf, evpn):
        "The l3vpn domain of a tenant."
        out = {"name": "dc", "evpn": evpn}
        leaking = len(sides(pair, leaf)) > 1
        if self.ids in ("all", leaf) or self.ids == "leaking" and leaking:
            out["domain-path-id"] = {
                "global-admin": AS,
                "local-admin": vni(pair, side),
            }
        return out

    def tenant(self, pair, side, leaf):
        "The entry of a tenant in /frr-vrf:vrf."
        number = setting(pair, "as").get(side, self.number(leaf))
        families = {}
        routes = {}
        for family in FAMILIES:
            unicast = {}
            unicast["redistribute"] = [{"protocol": "connected"}]
            if self.has_static(pair, side, leaf):
                unicast["redistribute"].append({"protocol": "static"})
            leaking = self.leaking(pair, side, leaf, family)
            if leaking:
                unicast["vpn-leaking"] = leaking
            families[family + "-unicast"] = unicast
            routes[family] = {"advertise": "enable"}
            readvertise = setting(pair, "readvertise").get(leaf)
            if readvertise:
                routes[family]["readvertise-evpn-routes"] = readvertise
            if setting(pair, "gateway_ip"):
                routes[family]["gateway-ip"] = setting(pair, "gateway_ip")
        evpn = {"l3vni": vni(pair, side), "ip-prefix-routes": routes}
        both = setting(pair, "way") == "evpn"
        if both or self.external:
            own = [{"global-admin": AS, "local-admin": vni(pair, side)}]
            taken = own
            if both:
                taken = [
                    {"global-admin": AS, "local-admin": vni(pair, s)} for s in "st"
                ]
            evpn["route-target"] = {"import": {"as2": taken}, "export": {"as2": own}}
        entry = {
            "name": vrf(pair, side),
            "type": "tenant",
            "frr-services:l3vpn": {"domain": [self.domain(pair, side, leaf, evpn)]},
            "frr-bgp:bgp": {
                "autonomous-system": number,
                "router-id": ADDRESS[leaf],
                "address-family": families,
            },
        }
        if setting(pair, "best_path"):
            entry["frr-bgp:bgp"]["best-path"] = setting(pair, "best_path")
        if self.has_static(pair, side, leaf):
            entry["frr-static:static-routes"] = self.static_routes(pair, leaf)
        return entry

    @staticmethod
    def static_routes(pair, leaf):
        return {
            "route": [
                {
                    "prefix": prefix(pair, family),
                    "gateway": [{"address": lan(pair, leaf, family, 2)}],
                }
                for family in FAMILIES
            ]
        }

    @staticmethod
    def has_static(pair, side, leaf):
        return (
            side == "s"
            and setting(pair, "source") == "static"
            and setting(pair, "origin") == leaf
        )

    def policies(self, node):
        "The policy statements of node."
        return []

    def config(self, node):
        "frr.conf of node."
        vrfs = [
            {
                "name": "default",
                "type": "underlay",
                "frr-bgp:bgp": self.default_bgp(node),
            }
        ]
        tree = {"frr-vrf:vrf": vrfs}
        policies = self.policies(node)
        if policies:
            tree["frr-policy:policy"] = {"policy-statement": policies}
        if node != MIDDLE:
            for pair in self.pairs:
                vrfs += [self.tenant(pair, side, node) for side in sides(pair, node)]
            domain = {
                "name": "dc",
                "underlay-vrf": "default",
                "transport": {"vxlan": {}},
            }
            if self.ids == "auto":
                domain["auto-domain-path-id"] = {"from-l3vni": {"local-admin": 1}}
            tree["frr-services:services"] = {"domain": [domain]}
        return (
            "interface %s-eth0\n ip address %s/24\nexit\n!\nyang-config json\n%s\n"
            % (
                node,
                ADDRESS[node],
                json.dumps(tree, indent=1),
            )
        )

    #
    # devices
    #

    def devices(self, leaf):
        "The commands that make the tenants of leaf."
        k = LEAVES.index(leaf) + 1
        out = [
            "sysctl -qw net.ipv4.ip_forward=1",
            "sysctl -qw net.ipv6.conf.all.forwarding=1",
            "sysctl -qw net.ipv4.icmp_ratelimit=0",
            "sysctl -qw net.ipv4.conf.all.rp_filter=0",
            "sysctl -qw net.ipv4.conf.default.rp_filter=0",
        ]
        for pair in self.pairs:
            for side in sides(pair, leaf):
                name, number = vrf(pair, side), vni(pair, side)
                mac = "02:%02x:00:00:%02x:%02x" % (k, number >> 8, number & 255)
                out += [
                    "ip link add %s type vrf table %d" % (name, number),
                    "ip link set %s up" % name,
                    "ip link add br%d address %s type bridge" % (number, mac),
                    "ip link set br%d master %s addrgenmode none" % (number, name),
                    "ip link add vx%d type vxlan id %d dstport 4789 local %s nolearning"
                    % (number, number, ADDRESS[leaf]),
                    "ip link set vx%d master br%d addrgenmode none" % (number, number),
                    "bridge link set dev vx%d learning off" % number,
                    "ip link set br%d up" % number,
                    "ip link set vx%d up" % number,
                ]
            if sides(pair, leaf):
                out += self.lan_and_host(pair, leaf)
            if self.has_connected(pair, leaf):
                out += self.net(pair)
        return out

    @staticmethod
    def lan_and_host(pair, leaf):
        "The LAN of a tenant on leaf, and the host on it in a VRF of its own."
        n = NUMBER[pair]
        return (
            """
            ip link add h{n} type vrf table {table}
            ip link set h{n} up
            ip link add lan{n} type veth peer name host{n}
            ip link set lan{n} master {tenant}
            ip link set host{n} master h{n}
            ip link set lan{n} up
            ip link set host{n} up
            ip addr add {lan4}/24 dev lan{n}
            ip addr add {lan6}/64 dev lan{n} nodad
            ip addr add {host4}/24 dev host{n}
            ip addr add {host6}/64 dev host{n} nodad
            ip route add default via {lan4} vrf h{n}
            ip -6 route add default via {lan6} vrf h{n}
            """.format(
                n=n,
                table=8000 + n,
                tenant=vrf(pair, host_side(pair, leaf)),
                lan4=lan(pair, leaf, "ipv4"),
                lan6=lan(pair, leaf, "ipv6"),
                host4=lan(pair, leaf, "ipv4", 2),
                host6=lan(pair, leaf, "ipv6", 2),
            )
            .strip()
            .splitlines()
        )

    @staticmethod
    def net(pair):
        "The commands that give a pair its connected prefix."
        n = NUMBER[pair]
        return [
            "ip link add net%d type dummy" % n,
            "ip link set net%d master %s" % (n, vrf(pair, "s")),
            "ip link set net%d up" % n,
            "ip addr add %s/24 dev net%d" % (inside(pair, "ipv4"), n),
            "ip addr add %s/64 dev net%d nodad" % (inside(pair, "ipv6"), n),
        ]

    @staticmethod
    def has_connected(pair, leaf):
        return (
            setting(pair, "origin") == leaf and setting(pair, "source") == "connected"
        )

    def build(self, tgen):
        switch = tgen.add_switch("sw1")
        for node in self.nodes:
            tgen.add_router(node)
            switch.add_link(tgen.gears[node], nodeif="%s-eth0" % node)

    def start(self, tgen):
        for node in self.nodes:
            router = tgen.gears[node]
            if node != MIDDLE:
                shell_all(router, self.devices(node))
            path = os.path.join(router.gearlogdir, "frr.conf")
            with open(path, "w", encoding="utf-8") as conf:
                conf.write(self.config(node))
            router.load_frr_config(path)
        tgen.start_router()

    def withdraw(self, tgen):
        "Every pair loses its prefix at the leaf that has it."
        for leaf in LEAVES:
            gone = [
                "ip link del net%d" % NUMBER[pair]
                for pair in self.pairs
                if self.has_connected(pair, leaf)
            ]
            shell_all(tgen.gears[leaf], gone)
            edits = [
                ("remove", vrf_xpath(vrf(pair, "s"), "/frr-static:static-routes"), None)
                for pair in self.pairs
                if self.has_static(pair, "s", leaf)
            ]
            if edits:
                edits_ok(tgen.gears[leaf], edits)

    def give_back(self, tgen):
        "Every pair has its prefix again."
        for leaf in LEAVES:
            commands, edits = [], []
            for pair in self.pairs:
                name = vrf(pair, "s")
                if self.has_connected(pair, leaf):
                    commands += self.net(pair)
                if self.has_static(pair, "s", leaf):
                    entry = {
                        "name": name,
                        "frr-static:static-routes": self.static_routes(pair, leaf),
                    }
                    edits.append(("merge", vrf_xpath(name), {"frr-vrf:vrf": [entry]}))
            shell_all(tgen.gears[leaf], commands)
            if edits:
                edits_ok(tgen.gears[leaf], edits)

    def places(self, pair):
        "The leaves and tenants that have the prefix of pair while it is there."
        out = {(leaf, side) for leaf in LEAVES for side in sides(pair, leaf)}
        if self.own_as_ends_it(pair):
            out -= {(leaf, "t") for leaf in LEAVES if self.hears_of_it(pair, leaf)}
        return out - set(setting(pair, "without"))

    def own_as_ends_it(self, pair):
        """Whether what a leaf announces again has the AS of the one that it would go
        to in its path: of the spine, or of the other leaves where the fabric has
        one AS and s, with that AS, leaks to a t of another one."""
        if self.external:
            return self.kind != "own-as"
        numbers = setting(pair, "as")
        return numbers.get("s", AS) == AS != numbers.get("t", AS)

    @staticmethod
    def hears_of_it(pair, leaf):
        "Whether t of leaf has the prefix from another leaf alone, that leaks it."
        if setting(pair, "way") == "evpn" or "t" not in sides(pair, leaf):
            return False
        imports = setting(pair, "imports").get(leaf, "st")
        return "s" not in sides(pair, leaf) or "t" not in imports


def shell_all(node, commands):
    "Run commands in one shell on node: each must succeed."
    if commands:
        node.cmd_raises("set -e\n" + "\n".join(commands))


#
# what is there
#


def show(router, command):
    "A show of router, {} while its daemon does not answer."
    try:
        return json.loads(router.vtysh_cmd("show %s json" % command))
    except ValueError:
        return {}


def tables(tgen, fabric):
    """(pair, family) -> (leaf, side) -> the paths of the pair's prefix there, as
    version, AS path, next hops and their VRF where it is another one, for every
    place that has it."""
    found = {(pair, family): {} for pair in fabric.pairs for family in FAMILIES}
    for leaf in LEAVES:
        for family in FAMILIES:
            shown = show(tgen.gears[leaf], "bgp vrf all %s unicast" % family)
            for pair in fabric.pairs:
                for side in sides(pair, leaf):
                    routes = shown.get(vrf(pair, side), {}).get("routes", {})
                    paths = routes.get(prefix(pair, family))
                    if paths:
                        found[(pair, family)][(leaf, side)] = [
                            {
                                "version": path.get("version"),
                                "best": bool(path.get("bestpath")),
                                "path": path.get("path", ""),
                                "hops": [
                                    hop.get("ip") for hop in path.get("nexthops", [])
                                ],
                                "vrf": path.get("nhVrfName"),
                            }
                            for path in paths
                        ]
    return found


def updates_sent(tgen, fabric):
    "The UPDATE messages that each node has sent to its neighbors."
    out = {}
    for node in fabric.nodes:
        neighbors = show(tgen.gears[node], "bgp neighbors")
        out[node] = sum(
            entry.get("messageStats", {}).get("updatesSent", 0)
            for entry in neighbors.values()
            if isinstance(entry, dict)
        )
    return out


def all_there(tgen, fabric):
    "Wait for the prefix of every pair at each of its places. Returns what lacks."

    def lacking():
        have = tables(tgen, fabric)
        return {
            "%s %s"
            % (pair, family): sorted(fabric.places(pair) - set(have[(pair, family)]))
            for pair in fabric.pairs
            for family in FAMILIES
            if fabric.places(pair) - set(have[(pair, family)])
        }

    _, result = topotest.run_and_expect(lacking, {}, count=90, wait=1)
    return result


def quiet(tgen, fabric):
    "Wait until no node sends UPDATE messages any more for three looks."
    seen = []

    def still():
        seen.append(updates_sent(tgen, fabric))
        return len(seen) > 3 and all(entry == seen[-1] for entry in seen[-3:])

    _, result = topotest.run_and_expect(still, True, count=60, wait=2)
    return result


def watch(tgen, fabric, seconds, begin):
    """Look at the tables over and over until seconds have passed since begin.
    Returns the looks: when, what tables() found, what updates_sent() counted."""
    looks = []
    while True:
        look = {"at": time.monotonic() - begin}
        look["tables"] = tables(tgen, fabric)
        look["updates"] = updates_sent(tgen, fabric)
        looks.append(look)
        if look["at"] >= seconds:
            return looks


def gone_at(looks, pair, family):
    "When the prefix was gone for good, None if it is still there."
    gone = None
    for look in looks:
        if look["tables"][(pair, family)]:
            gone = None
        elif gone is None:
            gone = round(look["at"], 1)
    return gone


#
# traffic
#


def carried(tgen, pair):
    "The packets that the leaves have sent into the L3VNIs of pair."
    total = 0
    for leaf in LEAVES:
        for side in sides(pair, leaf):
            out = tgen.gears[leaf].cmd_raises(
                "ip -j -s link show vx%d" % vni(pair, side)
            )
            total += json.loads(out)[0]["stats64"]["tx"]["packets"]
    return total


def trips(tgen, pair, family, count=5):
    "How often a packet of the host behind leaf1 goes from one leaf to another."
    before = carried(tgen, pair)
    tgen.gears["leaf1"].net.cmd_status(
        "ping -%s -c %d -i 0.2 -W 1 -I %s %s"
        % (family[-1], count, "h%d" % NUMBER[pair], inside(pair, family)),
        warn=False,
    )
    return (carried(tgen, pair) - before) / count


def reaches(tgen, pair, family, leaf):
    "Whether the host behind leaf has an answer from the prefix."
    code, _, _ = tgen.gears[leaf].net.cmd_status(
        "ping -%s -c 3 -i 0.2 -W 1 -I h%d %s"
        % (family[-1], NUMBER[pair], inside(pair, family)),
        warn=False,
    )
    return code == 0


def tenants_on_the_way(pair, ways):
    """The tenants of pair whose devices hops of kernel_ways() leave by. More than
    one: the own route and a leaked copy share the load."""
    found = set()
    for _, device in ways:
        for side in "st":
            if device in (vrf(pair, side), "br%d" % vni(pair, side)):
                found.add(side)
    return found


def kernel_ways(tgen, fabric, to=prefix):
    """Where the kernel of each leaf sends what goes to the prefix, in each tenant.
    to(pair, family) names another one."""
    out = {}
    for leaf in LEAVES:
        for family in FAMILIES:
            for pair in fabric.pairs:
                for side in sides(pair, leaf):
                    rows = tgen.gears[leaf].net.cmd_status(
                        "ip -%s -j route show vrf %s %s"
                        % (family[-1], vrf(pair, side), to(pair, family)),
                        warn=False,
                    )[1]
                    out["%s %s %s %s" % (pair, family, leaf, side)] = [
                        [
                            hop.get("gateway") or hop.get("via", {}).get("host"),
                            hop["dev"],
                        ]
                        for row in (json.loads(rows) if rows.strip() else [])
                        for hop in row.get("nexthops", [row])
                    ]
    return out


def named(found):
    "What tables() found, with names that a file can hold."
    return {
        "%s %s" % key: {"%s %s" % place: paths for place, paths in places.items()}
        for key, places in found.items()
        if places
    }


def record(tgen, name, looks, more):
    "Write what was seen, short, into a file of the run."
    out = {"more": more, "looks": []}
    last = None
    for look in looks:
        found = named(look["tables"])
        entry = {"at": round(look["at"], 1), "updates": look["updates"]}
        if found != last:
            entry["tables"] = last = found
        out["looks"].append(entry)
    path = os.path.join(tgen.gears["leaf1"].gearlogdir, name + ".json")
    with open(path, "w", encoding="utf-8") as seen:
        json.dump(out, seen, indent=1)
