#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the modules of this directory share: the leaves a, b and c, for which
../bgp_evpn_prefix_gateway/route_speaker.py speaks to r1 over one iBGP session,
an address that they announce, and the leaves r1 sends to for it.
"""

import json
import os
import subprocess
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

SPEAKER = os.path.join(CWD, "../bgp_evpn_prefix_gateway/route_speaker.py")
L3VNI = 2234
L2VNI = 100
VTEP = {"a": "10.100.0.11", "b": "10.100.0.12", "c": "10.100.0.13"}
RMAC = {"a": "02:00:00:00:0a:01", "b": "02:00:00:00:0b:01", "c": "02:00:00:00:0c:01"}
SEGMENT = "03443839ffff01000001"
FAMILIES = ("ipv4", "ipv6")
TABLES = ("vrf-blue", "vrf-red")
SUBNETS = {"ipv4": "10.20.0.%d/32", "ipv6": "2001:db8:20::%x/128"}
MACS = ("02:00:00:00:01:01", "02:00:00:00:01:02")

_speaker = []
_marks = iter(range(1, 250))


def l3_devices(router):
    "The tenants vrf-blue with the L3VNI 2234 and vrf-red."
    router.cmd_raises(
        """
ip link add vrf-blue type vrf table 10
ip link set dev vrf-blue up
ip link add vrf-red type vrf table 20
ip link set dev vrf-red up
ip link add br2234 address 52:54:00:00:01:ba type bridge stp_state 0
ip link set dev br2234 master vrf-blue
ip link add vxlan2234 type vxlan id 2234 dstport 4789 local 10.100.0.1 nolearning
ip link set dev vxlan2234 master br2234
ip link set dev br2234 up
ip link set dev vxlan2234 up
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.forwarding=1
"""
    )


def leaves_start(tgen):
    leaves = tgen.gears["leaves"]
    logdir = os.path.join(leaves.logdir, "leaves")
    os.makedirs(logdir, exist_ok=True)
    _speaker.append(
        leaves.popen(
            ["python3", SPEAKER, "10.0.0.100", "10.0.0.1", "65000", "65000"],
            stdin=subprocess.PIPE,
            stdout=open(os.path.join(logdir, "speaker.log"), "a"),
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    )


def leaves_stop():
    for process in _speaker:
        process.terminate()
        process.wait()
    _speaker.clear()


def send(line):
    process = _speaker[0]
    assert process.poll() is None, "the session of the leaves is gone"
    process.stdin.write(json.dumps(line) + "\n")
    process.stdin.flush()


def show(command):
    return json.loads(get_topogen().gears["r1"].vtysh_cmd(command + " json"))


def net_of(family, last, subnets=SUBNETS):
    return subnets[family] % last


def paths_of(family, net, table):
    "The paths of net in table, by the leaf they go to."
    leaf_of = {vtep: leaf for leaf, vtep in VTEP.items()}
    found = {}
    for path in show("show bgp vrf %s %s unicast %s" % (table, family, net)).get(
        "paths", []
    ):
        for hop in path["nexthops"]:
            address = hop["ip"].replace("::ffff:", "")
            if address in leaf_of:
                found[leaf_of[address]] = path
    return found


def is_used(path):
    return bool(path.get("bestpath", {}).get("overall") or path.get("multipath"))


def kernel_leaves(family, net, table):
    "The leaves the kernel sends to for net."
    leaf_of = {vtep: leaf for leaf, vtep in VTEP.items()}
    rows = json.loads(
        get_topogen()
        .gears["r1"]
        .cmd_raises("ip -%s -j route show vrf %s %s" % (family[-1], table, net))
        or "[]"
    )
    hops = [hop for row in rows for hop in row.get("nexthops", [row])]
    vias = [hop.get("gateway") or hop.get("via", {}).get("host", "") for hop in hops]
    return "".join(sorted(leaf_of.get(via.replace("::ffff:", ""), "?") for via in vias))


def neighbor_paths(net):
    "How many paths ce has for net."
    out = get_topogen().gears["ce"].vtysh_cmd("show bgp ipv4 unicast %s json" % net)
    return len(json.loads(out).get("paths", []))


class Address:
    "An address of vrf-blue in both families, and what the leaves say of it."

    def __init__(self, last, subnets=SUBNETS):
        self.last = last
        self.subnets = subnets
        self.sent = {}

    def net(self, family):
        return net_of(family, self.last, self.subnets)

    def _routes(self, mac, esi, kind):
        for family in FAMILIES:
            net = self.net(family)
            if kind == "prefix":
                yield {"type": "prefix", "prefix": net, "l3vni": L3VNI}
                continue
            route = {"type": "mac-ip", "mac": mac, "ip": net.split("/")[0]}
            route.update({"l2vni": L2VNI, "l3vni": L3VNI})
            if esi:
                route["esi"] = esi
            yield route

    def announce(self, leaf, number=None, mac=MACS[0], esi=None, kind="mac-ip", **more):
        "leaf has the address with this number of MAC Mobility."
        if leaf in self.sent and self.sent[leaf][0].get("mac") != mac:
            self.withdraw(leaf)
        routes = list(self._routes(mac, esi, kind))
        line = {"rd": VTEP[leaf], "vtep": VTEP[leaf], "rmac": RMAC[leaf]}
        line.update({"rts": [L2VNI, L3VNI], "routes": routes})
        if number is not None:
            line["mobility"] = number
        line.update({name.replace("_", "-"): value for name, value in more.items()})
        send(line)
        self.sent[leaf] = routes

    def withdraw(self, leaf):
        "leaf has the address no more."
        send({"withdraw": True, "rd": VTEP[leaf], "routes": self.sent.pop(leaf)})

    def expect(self, leaves, what, tables=TABLES, kernel=True):
        """Of the paths that are there bgpd uses those to leaves and no other, and
        the kernel sends there."""
        self._all_read(what)
        want = {}
        for table in tables:
            for family in FAMILIES:
                want["bgpd", table, family] = leaves
                if kernel:
                    want["kernel", table, family] = leaves

        def look():
            got = {}
            for who, table, family in want:
                net = self.net(family)
                if who == "kernel":
                    got[who, table, family] = kernel_leaves(family, net, table)
                    continue
                paths = paths_of(family, net, table)
                if sorted(paths) != sorted(self.sent):
                    return "%s has the paths of %s" % (table, sorted(paths))
                got[who, table, family] = "".join(
                    sorted(leaf for leaf in paths if is_used(paths[leaf]))
                )
            return got

        topotest.expect_within(look, want, 5, what)

    @staticmethod
    def _all_read(what):
        "All that was sent is read: a route behind it is there."
        mark = "10.21.0.%d" % next(_marks)
        route = {"type": "mac-ip", "mac": MACS[0], "ip": mark}
        route.update({"l2vni": L2VNI, "l3vni": L3VNI})
        line = {"rd": VTEP["c"], "vtep": VTEP["c"], "rmac": RMAC["c"]}
        line.update({"rts": [L3VNI], "routes": [route]})
        send(line)
        topotest.expect_within(
            lambda: sorted(paths_of("ipv4", mark + "/32", "vrf-red")),
            ["c"],
            30,
            what + ", the route behind it",
        )
