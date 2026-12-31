#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

r"""
The lab of the port-active suites: a host with one bond to two leaves, of which one
serves the whole port.

     hm                   h3        VLAN 10 is VNI 100, untagged to the hosts, VLAN 21 is
    /  \                  |         VNI 200, tagged. One VXLAN device on each leaf.
 leaf1  leaf2           leaf3       es1 is the port es1 of leaf1 and leaf2, port-active.
   |      |               |         leaf1 has the better preference.
   +------+-------+-------+
              10.0.0.0/24, iBGP between all three

The bond of the host speaks LACP, or is in active-backup mode with link monitoring. The
port of a leaf is a bond with one member of the same kind, or with "no-bond" the link
itself, beside a host in active-backup mode.
"""

import json
import os
import signal
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import start_daemons_beside_mgmtd
from lib.evpn_segment import segment_path, type3
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen, get_topogen

FRAMES = os.path.join(CWD, "../bgp_evpn_lacp_host/frames.py")
# between two frames of it, in seconds
INTERVAL = 0.005
LEAVES = ("leaf1", "leaf2", "leaf3")
VTEP = {"leaf1": "10.100.0.1", "leaf2": "10.100.0.2", "leaf3": "10.100.0.3"}
SEGMENT = {"leaf1": 200, "leaf2": 100}
SYSTEM = "02:00:00:00:0e:01"
ESI = type3(SYSTEM, 1)
MAC = {"hm": "02:00:00:00:00:1f", "h3": "02:00:00:00:00:13"}
MEMBER = {"leaf1": "hm-eth0", "leaf2": "hm-eth1"}
VNIS = (100, 200)
HOW = {
    "lacp": "mode 802.3ad miimon 50 lacp_rate fast xmit_hash_policy layer3+4",
    "active-backup": "mode active-backup miimon 50",
    "no-bond": "mode active-backup miimon 50",
}
# what a leaf that does not serve tells the host
SIGN = {
    "lacp": "lacp-out-of-sync",
    "active-backup": "links-down",
    "no-bond": "links-down",
}


def other_of(leaf):
    return "leaf2" if leaf == "leaf1" else "leaf1"


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for leaf in LEAVES:
        tgen.add_router(leaf)
        switch.add_link(tgen.gears[leaf], nodeif=leaf + "-eth0")
    for host in MAC:
        tgen.add_router(host)
    for leaf, member in MEMBER.items():
        tgen.add_link(tgen.gears[leaf], tgen.gears["hm"], leaf + "-eth1", member)
    tgen.add_link(tgen.gears["leaf3"], tgen.gears["h3"], "leaf3-eth2", "h3-eth0")


def bond(how, rate):
    "The words that make the bond. rate: how often each side asks the other for LACP."
    return HOW[how].replace("lacp_rate fast", "lacp_rate " + rate)


def leaf_dataplane(leaf, how, rate):
    port = leaf + "-eth1" if leaf in SEGMENT else leaf + "-eth2"
    commands = [
        "ip link add br0 type bridge stp_state 0 vlan_filtering 1 vlan_default_pvid 0",
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % VTEP[leaf],
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on neigh_suppress on learning off",
    ]
    for vid, vni in ((10, 100), (21, 200)):
        commands += [
            "bridge vlan add dev vxlan0 vid %d" % vid,
            "bridge vlan add dev vxlan0 vid %d tunnel_info id %d" % (vid, vni),
        ]
    if leaf in SEGMENT and how == "no-bond":
        commands += [
            "ip link set %s down" % port,
            "ip link set %s name es1" % port,
        ]
        port = "es1"
    elif leaf in SEGMENT:
        # the host has to see one partner
        system = " ad_actor_system " + SYSTEM if how == "lacp" else ""
        commands += [
            "ip link set %s down" % port,
            "ip link add es1 address %s type bond %s%s"
            % (SYSTEM, bond(how, rate), system),
            "ip link set %s master es1" % port,
        ]
        port = "es1"
    commands += [
        "ip link set %s master br0 addrgenmode none" % port,
        "bridge vlan add vid 10 pvid untagged dev %s" % port,
        "bridge vlan add vid 21 dev %s" % port,
        "ip link set %s up" % port,
        "ip link set br0 up",
        "ip link set vxlan0 up",
    ]
    for command in commands:
        get_topogen().net[leaf].cmd_raises(command)


def host_dataplane(how, rate):
    net = get_topogen().net["hm"]
    get_topogen().net["h3"].cmd_raises("ip link set h3-eth0 address " + MAC["h3"])
    net.cmd_raises(
        "ip link add bond0 address %s type bond %s" % (MAC["hm"], bond(how, rate))
    )
    for member in MEMBER.values():
        net.cmd_raises("ip link set %s down" % member)
        net.cmd_raises("ip link set %s master bond0" % member)
    net.cmd_raises("ip link set bond0 up")


def lab(name, how, rate="fast"):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, name)
    tgen.start_topology()
    host_dataplane(how, rate)
    for leaf in LEAVES:
        leaf_dataplane(leaf, how, rate)
        tgen.gears[leaf].load_frr_config(
            os.path.join(CWD, leaf, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    for leaf in LEAVES:
        config_loads_ok(tgen.gears[leaf])
    for leaf in SEGMENT:
        configured(leaf)
    return tgen


def configured(leaf, mode="port-active", preference=None, **election):
    "The segment of the leaf. election: more leaves of df-election, _ stands for -."
    settings = {name.replace("_", "-"): value for name, value in election.items()}
    settings["preference"] = SEGMENT[leaf] if preference is None else preference
    entry = {
        "name": "es1",
        "esi": ESI,
        "interface": "es1",
        "mode": mode,
        "df-election": settings,
    }
    data = {"frr-services:ethernet-segment": [entry]}
    return edit_ok(get_topogen().gears[leaf], "replace", segment_path("es1"), data)


def signalled(leaf, daemon, sig):
    node = get_topogen().gears[leaf]
    return node.signal_locked_pidfile("/var/run/frr/%s.pid" % daemon, sig)


def as_before(how):
    "For a fixture: leaf1 serves in front of the case, and what it changed goes back."
    within(90, lambda: one_serves("leaf1", how), "leaf1 serves the port")
    yield how
    for leaf in SEGMENT:
        node = get_topogen().gears[leaf]
        node.run("ip link set %s-eth0 up" % leaf)
        get_topogen().net["hm"].cmd("ip link set %s up" % MEMBER[leaf])
        gone = [d for d in ("zebra", "bgpd") if not signalled(leaf, d, signal.SIGCONT)]
        if gone:
            start_daemons(leaf, *gone)
        configured(leaf)


def start_daemons(leaf, *daemons):
    "mgmtd is up: a daemon gets the configuration of now, not that of the file."
    start_daemons_beside_mgmtd(get_topogen(), leaf, list(daemons))


#
# the state
#


def zebra_says(leaf, command):
    "vtysh waits for each daemon it asks, and one of them may stand."
    node = get_topogen().gears[leaf]
    return node.vtysh_cmd("show evpn " + command, isjson=True, daemon="zebra")


def zebra_es(leaf):
    "The segment as zebra has it."
    said = zebra_says(leaf, "es %s json" % ESI)
    said = said[0] if isinstance(said, list) and said else said
    return said if isinstance(said, dict) else {}


def forwards(leaf):
    "The VNIs that the leaf forwards for at the port."
    out = []
    for vni in VNIS:
        said = zebra_says(leaf, "es-evi vni %d detail json" % vni)
        rows = said if isinstance(said, list) else [said or {}]
        out += [vni for row in rows if row.get("esi") == ESI and row.get("forwarder")]
    return out


def members(leaf):
    "The nodes that the leaf has for the segment by their ES routes."
    said = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI, isjson=True)
    )
    return sorted(vtep["vtep_ip"] for vtep in said.get("vteps", []))


def announced(*leaves):
    "None if the segment is announced by these leaves alone."
    wanted = [VTEP[leaf] for leaf in leaves]
    return None if members("leaf3") == wanted else "leaf3 has %s" % members("leaf3")


def links_come_back(come):
    """The links of the host are down, and come(leaf) gives it that to a leaf. leaf1 is
    announced before the link to leaf2 is there: a host that is silent in LACP stays at
    the leaf that is announced first."""
    within(30, announced, "no leaf is announced")
    come("leaf1")
    within(15, lambda: announced("leaf1"), "leaf1 is announced")
    come("leaf2")


def partner_state(link):
    "What the host has heard on its link in LACP. The kernel has no number for a link that is new."
    path = "/sys/class/net/%s/bonding_slave/ad_partner_oper_port_state" % link
    state = get_topogen().net["hm"].cmd("cat " + path).strip()
    return int(state) if state.isdigit() else 0


def host_uses():
    "The leaves that the host sends to: the links of its group, or its active one."
    net = get_topogen().net["hm"]

    def value(link, name):
        return net.cmd("cat /sys/class/net/%s/%s" % (link, name)).strip()

    if "active-backup" in value("bond0", "bonding/mode"):
        active = value("bond0", "bonding/active_slave")
        return [leaf for leaf, member in MEMBER.items() if member == active]
    uses = []
    for leaf, member in MEMBER.items():
        state = partner_state(member)
        group = value(member, "bonding_slave/ad_aggregator_id")
        # the partner is in sync, collects and distributes
        if (
            state & 0x38 == 0x38
            and group == value("bond0", "bonding/ad_aggregator")
            and value(member, "operstate") == "up"
        ):
            uses.append(leaf)
    return uses


def one_serves(leaf, how, standby=True):
    """None if the leaf serves the whole port, and the host uses it alone. standby: the
    other one is there, gives its sign and is announced."""
    es = zebra_es(leaf)
    if forwards(leaf) != list(VNIS) or es.get("hostSignal") != "none":
        return "%s: forwards %s, %s" % (leaf, forwards(leaf), es)
    if host_uses() != [leaf]:
        return "the host uses %s" % host_uses()
    if not standby:
        return None
    other = other_of(leaf)
    es = zebra_es(other)
    if forwards(other) or es.get("hostSignal") != SIGN[how] or not es.get("canServe"):
        return "%s: forwards %s, %s" % (other, forwards(other), es)
    if ("operUp" in es.get("flags", [])) != (how == "lacp"):
        return "%s: %s" % (other, es.get("flags"))
    peers = [VTEP[name] for name in SEGMENT]
    return None if members("leaf3") == peers else "leaf3 has %s" % members("leaf3")


def within(limit, check, what):
    return topotest.expect_within(check, None, limit, what, wait=0.2)


#
# the frames
#


class Stream:
    """A flow each 5 ms from hm to h3 and one from h3 to hm, for as long as the block
    and the time behind it. Then: what was lost, and which links the last ones took."""

    number = 0

    def __init__(self, seconds):
        Stream.number += 1
        self.count = int(seconds / INTERVAL)
        self.tag = "_%d_" % Stream.number
        self.got = None
        self.ears, self.mouths = [], []

    def _popen(self, host, *words):
        return (
            get_topogen()
            .net[host]
            .popen(
                [sys.executable, FRAMES] + list(words),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
        )

    def __enter__(self):
        for host, links in (("h3", ["h3-eth0"]), ("hm", list(MEMBER.values()))):
            ear = self._popen(host, "hear", self.tag, *links)
            self.ears.append(ear)
            assert ear.stdout.readline().strip() == "ready", host
        for host, link, to in (("hm", "bond0", "h3"), ("h3", "h3-eth0", "hm")):
            words = (link, MAC[host], MAC[to], self.tag, str(self.count))
            self.mouths.append(self._popen(host, "say", *words))
        topotest.sleep(1, "frames go both ways")
        return self

    def __exit__(self, failed, *_):
        for mouth in self.mouths:
            if failed:
                mouth.terminate()
            mouth.communicate(timeout=self.count * INTERVAL * 4 + 30)
        if not failed:
            topotest.sleep(0.5, "the last frames arrive")
        out = [ear.communicate(timeout=30)[0] for ear in self.ears]
        if not failed:
            h3, hm = (json.loads(text) for text in out)
            self.got = {"to h3": h3["h3-eth0"], "to hm": {}}
            self.links = {leaf: hm[member] for leaf, member in MEMBER.items()}
            for leaf in MEMBER:
                for number, copies in self.links[leaf].items():
                    sofar = self.got["to hm"].get(number, 0)
                    self.got["to hm"][number] = sofar + copies

    def lost(self, way):
        "The seconds without a frame: all together, and the longest time."
        missing, run, longest = 0, 0, 0
        for number in range(self.count):
            if str(number) in self.got[way]:
                run = 0
                continue
            missing, run = missing + 1, run + 1
            longest = max(longest, run)
        return missing * INTERVAL, longest * INTERVAL

    def check(self, record, name, limit, leaf):
        """Less than limit seconds are lost, no frame came twice, and the last second
        went to the host over the link of leaf alone."""
        for way, got in self.got.items():
            total, longest = self.lost(way)
            record("%s %s" % (name, way), "%.2f s, %.2f s at once" % (total, longest))
            topotest.logger.info("MEASURED %s %s: %.2f s", name, way, total)
            assert max(got.values(), default=0) < 2, "%s: a frame came twice" % way
            assert total < limit, "%s: %.2f s are lost" % (way, total)
        last = range(self.count - int(1 / INTERVAL), self.count)
        for way, got in self.got.items():
            assert all(str(number) in got for number in last), "%s: the end" % way
        ways = [name for name, got in self.links.items() if str(last[-1]) in got]
        assert ways == [leaf], ways
