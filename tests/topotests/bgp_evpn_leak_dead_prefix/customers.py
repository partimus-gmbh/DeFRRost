# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two tenants that import from each other, and both have the same prefix from a router
of a customer: the pairs CUSTOMER_PAIRS of fabric.py, in an iBGP mesh.

One node, customer, has all customer routers, a VRF for each. Each is an eBGP
neighbor of its tenant on one leaf and announces the prefix of the pair and a
default route, both families. Behind each are two addresses that answer and say
which customer router it was: one in the prefix, one that only the default route
leads to. Every leaf has a host in each of its tenants, and the kernels of the
leaves choose among equal paths by addresses and ports.
"""

import json
import os
import subprocess
import sys

from lib import topotest
from bgp_evpn_leak_dead_prefix import fabric
from bgp_evpn_leak_dead_prefix.fabric import (
    FAMILIES,
    LEAVES,
    NUMBER,
    setting,
    sides,
    vrf,
)

CUSTOMER = "customer"
CUSTOMER_AS = {"s": 64601, "t": 64602}
DEFAULT = {"ipv4": "0.0.0.0/0", "ipv6": "::/0"}
TO = ("prefix", "default")
FLOWS = 200
TRAFFIC = os.path.join(
    os.path.dirname(os.path.realpath(__file__)), "customer_traffic.py"
)


def router(pair, side):
    "The VRF of a customer router on the node customer, and its link on both ends."
    return "c%d%s" % (NUMBER[pair], side)


def link(pair, side, family, end):
    "The address of the leaf (1) or of the customer router (2) on their link."
    n, k = 100 + NUMBER[pair], 21 + "st".index(side)
    if family == "ipv4":
        return "10.%d.%d.%d" % (n, k, end)
    return "2001:db8:%d:%d::%d" % (n, k, end)


def lan(pair, side, leaf, family, end):
    "The address of the leaf (1) or of the host (2) on the LAN of a tenant."
    n, k = 100 + NUMBER[pair], 1 + LEAVES.index(leaf) + 10 * "st".index(side)
    if family == "ipv4":
        return "10.%d.%d.%d" % (n, k, end)
    return "2001:db8:%d:%d::%d" % (n, k, end)


def target(pair, family, to):
    "The address of both customer routers of pair that a host sends to."
    if to == "prefix":
        return fabric.inside(pair, family)
    if family == "ipv4":
        return "198.18.%d.1" % NUMBER[pair]
    return "2001:db8:ffff:%d::1" % NUMBER[pair]


def host(pair, side):
    return "h%d%s" % (NUMBER[pair], side)


def expired(tgen):
    "The packets whose hop limit has ended on a leaf."
    total = 0
    for leaf in LEAVES:
        rows = tgen.gears[leaf].cmd_raises("cat /proc/net/snmp /proc/net/snmp6")
        names = None
        for row in rows.splitlines():
            words = row.split()
            if words[0] == "Icmp6OutTimeExcds":
                total += int(words[1])
            elif words[0] == "Icmp:":
                if names:
                    total += int(words[names.index("OutTimeExcds")])
                names = words
    return total


def leads_to_the_other(ways, pair):
    """The leaves whose two tenants have the VRF of each other among the next hops
    for the same prefix. ways is a value of Customers.paths()."""

    def leads(leaf, side, other):
        hops = ways[(leaf, side)]["kernel"]
        return vrf(pair, other) in [device for _, device in hops]

    return [
        leaf
        for leaf, side in ways
        if side == "s" and leads(leaf, "s", "t") and leads(leaf, "t", "s")
    ]


class Customers(fabric.Fabric):
    def __init__(self, pairs, ids=None):
        super().__init__("mesh", pairs, ids)
        self.answers = None

    def routers(self, leaf=None):
        "The customer routers of all pairs, or those at leaf, as pair and side."
        return [
            (pair, side)
            for pair in self.pairs
            for side, at in setting(pair, "customers").items()
            if leaf in (None, at)
        ]

    def hosts(self, pair):
        return [(leaf, side) for leaf in LEAVES for side in sides(pair, leaf)]

    #
    # configuration
    #

    @staticmethod
    def neighbors(pair, side, end, number, more):
        "The neighbor at the end of the link of a customer router, one a family."
        return [
            {
                "address": link(pair, side, family, end),
                "remote-as": number,
                "address-family": {
                    other
                    + "-unicast": (
                        dict({"admin-state": "enable"}, **more)
                        if other == family
                        else {"admin-state": "disable"}
                    )
                    for other in FAMILIES
                },
            }
            for family in FAMILIES
        ]

    @staticmethod
    def customer_as(pair, side):
        return setting(pair, "customer_as") or CUSTOMER_AS[side]

    @staticmethod
    def host_routes(pair, side):
        "The address of a customer router, over the link to it."
        return {
            "route": [
                {
                    "prefix": "%s/%d"
                    % (link(pair, side, family, 2), 32 if family == "ipv4" else 128),
                    "interface": [{"name": "l" + router(pair, side)}],
                }
                for family in FAMILIES
            ]
        }

    @staticmethod
    def external_bgp():
        timers = {"keepalive": 3, "holdtime": 9, "connect-retry": 1}
        return {"ebgp-requires-policy": False, "neighbor-defaults": {"timers": timers}}

    def tenant(self, pair, side, leaf):
        entry = super().tenant(pair, side, leaf)
        bgp = entry["frr-bgp:bgp"]
        if (pair, side) in self.routers(leaf):
            bgp.update(self.external_bgp())
            bgp["neighbor"] = self.neighbors(
                pair, side, 2, self.customer_as(pair, side), {}
            )
            if setting(pair, "gateway_ip"):
                # the gateway of its routes: the other leaves look for a host route
                entry["frr-static:static-routes"] = self.host_routes(pair, side)
                for family in bgp["address-family"].values():
                    family["redistribute"].append({"protocol": "static"})
        paths = setting(pair, "maximum_paths")
        if paths:
            for family in bgp["address-family"].values():
                family["maximum-paths"] = {"ebgp": paths, "ibgp": paths}
        return entry

    def customer(self, pair, side):
        "The entry of a customer router in /frr-vrf:vrf."
        number = setting(pair, "as").get(side, fabric.AS)
        more = {}
        if side in setting(pair, "longer"):
            more["export-route-map"] = "LONGER"
        bgp = self.external_bgp()
        bgp["autonomous-system"] = self.customer_as(pair, side)
        bgp["router-id"] = link(pair, side, "ipv4", 2)
        bgp["neighbor"] = self.neighbors(pair, side, 1, number, more)
        bgp["address-family"] = {
            family
            + "-unicast": {
                "network": [
                    {"prefix": fabric.prefix(pair, family)},
                    {"prefix": DEFAULT[family]},
                ]
            }
            for family in FAMILIES
        }
        routes = [
            {
                "prefix": DEFAULT[family],
                "gateway": [{"address": fabric.inside(pair, family)[:-1] + "2"}],
            }
            for family in FAMILIES
        ]
        return {
            "name": router(pair, side),
            "type": "tenant",
            "frr-bgp:bgp": bgp,
            "frr-static:static-routes": {"route": routes},
        }

    def config(self, node):
        if node != CUSTOMER:
            return self.link_addresses(self.routers(node), 1) + super().config(node)
        longer = {
            "sequence": 10,
            "action": "permit",
            "set-action": [
                {
                    "action": "frr-bgp-route-map:as-path-prepend",
                    "rmap-set-action": {
                        "frr-bgp-route-map:prepend-as-path": str(fabric.ONE_AS)
                    },
                }
            ],
        }
        tree = {
            "frr-vrf:vrf": [self.customer(*which) for which in self.routers()],
            "frr-route-map:lib": {"route-map": [{"name": "LONGER", "entry": [longer]}]},
        }
        return "%syang-config json\n%s\n" % (
            self.link_addresses(self.routers(), 2),
            json.dumps(tree, indent=1),
        )

    #
    # devices
    #

    def devices(self, leaf):
        if leaf == CUSTOMER:
            return self.customer_devices()
        out = super().devices(leaf)
        out += [
            "sysctl -qw net.%s.fib_multipath_hash_policy=1" % family
            for family in FAMILIES
        ]
        for pair, side in self.routers(leaf):
            out += self.link_end(pair, side, vrf(pair, side))
        return out

    @staticmethod
    def link_end(pair, side, master):
        name = router(pair, side)
        return [
            "ip link set l%s master %s" % (name, master),
            "ip link set l%s up" % name,
            "sysctl -qw net.ipv6.conf.l%s.accept_dad=0" % name,
        ]

    @staticmethod
    def link_addresses(routers, end):
        """The interfaces of frr.conf for the links of customer routers: the start of
        a router takes the addresses away that a link has before."""
        return "".join(
            "interface l%s\n ip address %s/24\n ipv6 address %s/64\nexit\n!\n"
            % (
                router(pair, side),
                link(pair, side, "ipv4", end),
                link(pair, side, "ipv6", end),
            )
            for pair, side in routers
        )

    def lan_and_host(self, pair, leaf):
        "The LAN of each tenant on leaf, and the host on it in a VRF of its own."
        out = []
        for side in sides(pair, leaf):
            name = "%d%s" % (NUMBER[pair], side)
            out += [
                "ip link add h%s type vrf table %d"
                % (name, 10000 + fabric.vni(pair, side)),
                "ip link set h%s up" % name,
                "ip link add lan%s type veth peer name host%s" % (name, name),
                "ip link set lan%s master %s" % (name, vrf(pair, side)),
                "ip link set host%s master h%s" % (name, name),
                "ip link set lan%s up" % name,
                "ip link set host%s up" % name,
            ]
            for family, length, more in (("ipv4", 24, ""), ("ipv6", 64, " nodad")):
                gateway = lan(pair, side, leaf, family, 1)
                out += [
                    "ip addr add %s/%d dev lan%s%s" % (gateway, length, name, more),
                    "ip addr add %s/%d dev host%s%s"
                    % (lan(pair, side, leaf, family, 2), length, name, more),
                    "ip -%s route add default via %s vrf h%s"
                    % (family[-1], gateway, name),
                ]
        return out

    def customer_devices(self):
        out = [
            "sysctl -qw net.ipv4.ip_forward=1",
            "sysctl -qw net.ipv6.conf.all.forwarding=1",
            "sysctl -qw net.ipv4.conf.all.rp_filter=0",
            "sysctl -qw net.ipv4.conf.default.rp_filter=0",
        ]
        for pair, side in self.routers():
            name = router(pair, side)
            out += [
                "ip link add %s type vrf table %d" % (name, fabric.vni(pair, side)),
                "ip link set %s up" % name,
                "ip link add n%s type dummy" % name,
                "ip link set n%s master %s" % (name, name),
                "ip link set n%s up" % name,
                "ip addr add %s/24 dev n%s" % (target(pair, "ipv4", "prefix"), name),
                "ip addr add %s/64 dev n%s nodad"
                % (target(pair, "ipv6", "prefix"), name),
                "ip addr add %s/32 dev n%s" % (target(pair, "ipv4", "default"), name),
                "ip addr add %s/128 dev n%s nodad"
                % (target(pair, "ipv6", "default"), name),
                # the link keeps its IPv6 address while it is down
                "sysctl -qw net.ipv6.conf.l%s.keep_addr_on_down=1" % name,
            ]
            out += self.link_end(pair, side, name)
        return out

    def build(self, tgen):
        super().build(tgen)
        tgen.add_router(CUSTOMER)
        for pair, side in self.routers():
            name = "l" + router(pair, side)
            leaf = tgen.gears[setting(pair, "customers")[side]]
            tgen.add_link(leaf, tgen.gears[CUSTOMER], name, name)

    def start(self, tgen):
        nodes = self.nodes
        self.nodes = nodes + (CUSTOMER,)
        super().start(tgen)
        self.nodes = nodes
        command = [sys.executable, TRAFFIC, "answer"]
        for pair, side in self.routers():
            for family in FAMILIES:
                for to in TO:
                    command += [side, router(pair, side), target(pair, family, to)]
        self.answers = tgen.gears[CUSTOMER].popen(command, stdout=subprocess.DEVNULL)

    def stop(self):
        if self.answers:
            self.answers.kill()
            self.answers.wait()

    def link_of(self, tgen, pair, side, state):
        "Take the link of a customer router down or up, at its own end."
        name = router(pair, side)
        tgen.gears[CUSTOMER].cmd_raises("ip link set l%s %s" % (name, state))

    #
    # what is there
    #

    def settled(self, tgen, down=()):
        """Wait until every customer router but those in down has its sessions, those
        in down have none, and no leaf sends UPDATE messages any more."""

        def wrong():
            found = []
            for leaf in LEAVES:
                for pair, side in self.routers(leaf):
                    name = vrf(pair, side)
                    shown = fabric.show(tgen.gears[leaf], "bgp vrf %s neighbors" % name)
                    for family in FAMILIES:
                        entry = shown.get(link(pair, side, family, 2), {})
                        up = entry.get("bgpState") == "Established"
                        if up == ((pair, side) in down):
                            found.append("%s %s %s" % (pair, side, family))
            return found

        _, result = topotest.run_and_expect(wrong, [], count=90, wait=1)
        assert result == [], "the sessions with customer routers: %s" % result
        assert fabric.quiet(tgen, self), "updates go on"

    def paths(self, tgen):
        """pair, family, to -> leaf, side -> the paths of BGP and the next hops of
        the kernel."""
        out = {}
        for leaf in LEAVES:
            for family in FAMILIES:
                shown = fabric.show(tgen.gears[leaf], "bgp vrf all %s unicast" % family)
                for pair in self.pairs:
                    for side in sides(pair, leaf):
                        name = vrf(pair, side)
                        routes = shown.get(name, {}).get("routes", {})
                        for to in TO:
                            what = DEFAULT[family]
                            if to == "prefix":
                                what = fabric.prefix(pair, family)
                            found = [
                                {
                                    "path": path.get("path"),
                                    "valid": bool(path.get("valid")),
                                    "best": bool(path.get("bestpath")),
                                    "multipath": bool(path.get("multipath")),
                                    "from": path.get("pathFrom"),
                                    "hops": [
                                        hop.get("ip")
                                        for hop in path.get("nexthops", [])
                                    ],
                                }
                                for path in routes.get(what, [])
                            ]
                            kernel = self.kernel(tgen, leaf, name, family, what)
                            out.setdefault((pair, family, to), {})[(leaf, side)] = {
                                "bgp": found,
                                "kernel": kernel,
                            }
        return out

    @staticmethod
    def kernel(tgen, leaf, name, family, what):
        what = "default" if what == DEFAULT[family] else what
        rows = tgen.gears[leaf].cmd_raises(
            "ip -%s -j route show vrf %s %s" % (family[-1], name, what)
        )
        return [
            [hop.get("gateway") or hop.get("via", {}).get("host"), hop.get("dev")]
            for row in (json.loads(rows) if rows.strip() else [])
            for hop in row.get("nexthops", [row])
        ]

    @staticmethod
    def flows(tgen, pair, leaf, side, family, to):
        """What becomes of the flows of the host in side at leaf (customer_traffic.py),
        and how many packets have gone from one tenant of leaf into the other one,
        how many of them its kernel dropped there, and how many packets have come to
        the end of their hop limit on any leaf."""

        def between():
            "The packets that the VRF devices of the tenants have sent and dropped."
            rows = [
                json.loads(
                    tgen.gears[leaf].cmd_raises("ip -j -s link show " + vrf(pair, one))
                )[0]["stats64"]["tx"]
                for one in sides(pair, leaf)
            ]
            return [
                sum(row["packets"] for row in rows),
                sum(row["errors"] + row["dropped"] for row in rows),
            ]

        before, ended = between(), expired(tgen)
        out = tgen.gears[leaf].cmd_raises(
            "%s %s flows %s %s %d"
            % (
                sys.executable,
                TRAFFIC,
                host(pair, side),
                target(pair, family, to),
                FLOWS,
            )
        )
        found = json.loads(out)
        found["expired"] = expired(tgen) - ended
        found["between"], found["dropped"] = (
            now - was for now, was in zip(between(), before)
        )
        return found

    def streams(self, tgen, pair):
        "A stream from every host of pair to the prefix, both families."
        return {
            (leaf, side, family): tgen.gears[leaf].popen(
                [
                    sys.executable,
                    TRAFFIC,
                    "stream",
                    host(pair, side),
                    target(pair, family, "prefix"),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            for leaf, side in self.hosts(pair)
            for family in FAMILIES
        }

    @staticmethod
    def ended(streams):
        "End the streams. Returns the runs of each."
        for popen in streams.values():
            popen.stdin.close()
        out = {}
        for key, popen in streams.items():
            popen.stdin = None
            text = popen.communicate(timeout=60)[0]
            assert popen.returncode == 0, "the stream of %s %s %s failed" % key
            out[key] = json.loads(text)
        return out
