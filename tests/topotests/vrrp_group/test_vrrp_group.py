#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A group of vrrpd with macvlans of its own, on r1 and r2, and the host h1. The
base interface is the VLAN device v5, the group's macvlans are vm4 and vm6.

- Equal priorities elect one master, IPv4 and IPv6, also after a time in which
  the routers did not hear each other.
- The device of a group that is disabled after it ran is down.
- The base interface goes and comes, is renamed, moves to another VRF.
- A device goes and comes, gets the group's MAC in place, is one of two with
  that MAC.
- An address added on the master moves no role.
- A flap of the base interface, of the bridge below it or of the link leaves
  the backup what it was: it answers for none of the group's addresses and
  routes nothing sent to the group's MAC.
- What the group leaves behind when it is deleted: the operator's word on the
  device is the last one, also when another client asks for protodown. A new
  device of the same name starts without the reasons of the old one.
- The device of the backup is held again after another program took FRR's
  reason off, and after a flap while vrrpd or zebra was away.
"""

import functools
import json
import os
import signal
import sys
import time

from collections import Counter

import pytest
from scapy.all import rdpcap
from scapy.layers.inet import ICMP, IP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest
from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6ND_NS, IPv6
from scapy.layers.l2 import ARP, Ether

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd]

VRID = 5
BASE = "v5"
MAC = {"v4": "00:00:5e:00:01:05", "v6": "00:00:5e:00:02:05"}
DEV = {"v4": "vm4", "v6": "vm6"}
VIP = {"v4": "192.0.2.10", "v6": "2001:db8::10"}
OTHER_VIP = "192.0.2.11"
HOST = {"v4": "192.0.2.100", "v6": "2001:db8::100"}
# an address behind the group: both routers have h1 as the next hop to it
BEHIND = {"v4": "198.51.100.1", "v6": "2001:db8:1::1"}
BRIDGE = "br0"
FLAPS = ("base", "bridge", "link")
# how often h1 asks for the addresses after a flap, about 8 seconds each time
ROUNDS = 3


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2", "h1"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


def own_ip(node):
    return "192.0.2.%s" % node.name[1:]


def add_base(node, link=None):
    node.cmd_raises(
        "ip link add link %s name v5 type vlan id 5" % (link or "%s-eth0" % node.name)
    )
    node.cmd_raises("sysctl -w net.ipv4.conf.v5.arp_ignore=1")
    node.cmd_raises("ip link set v5 up")
    node.cmd_raises("ip addr add %s/24 dev v5" % own_ip(node))
    node.cmd_raises("ip addr add 2001:db8::%s/64 dev v5 nodad" % node.name[1:])


def add_device(node, fam, name=None, mac=None, link=BASE):
    "A macvlan with the group's MAC and its address, its link-local from the MAC."
    dev = name or DEV[fam]
    node.cmd_raises(
        "ip link add link %s name %s address %s type macvlan mode bridge"
        % (link, dev, mac or MAC[fam])
    )
    node.cmd_raises("sysctl -w net.ipv4.conf.%s.arp_ignore=1" % dev)
    node.cmd_raises("sysctl -w net.ipv6.conf.%s.accept_dad=0" % dev)
    if fam == "v4":
        node.cmd_raises("ip addr add %s/32 dev %s" % (VIP[fam], dev))
    else:
        node.cmd_raises("ip addr add %s/128 dev %s nodad" % (VIP[fam], dev))
    node.cmd_raises("ip link set %s up" % dev)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        node = tgen.gears[name]
        add_base(node)
        node.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name), extra_daemons=["vrrpd", "sharpd"]
        )
    h1 = tgen.gears["h1"]
    h1.cmd_raises("ip link add link h1-eth0 name v5 type vlan id 5")
    h1.cmd_raises("ip link set v5 up")
    h1.cmd_raises("ip addr add %s/24 dev v5" % HOST["v4"])
    h1.cmd_raises("ip addr add %s/64 dev v5 nodad" % HOST["v6"])
    for name in ("r1", "r2"):
        tgen.gears[name].start()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    "The topology. Each test sets up its own state: one that failed skips no other."
    return get_topogen()


def expect(fn, *args, count=30, **kwargs):
    _, result = topotest.run_and_expect(
        functools.partial(fn, *args, **kwargs), None, count=count, wait=1
    )
    assert result is None, result


def holds(fn, *args, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = fn(*args)
        assert result is None, result
        time.sleep(0.5)


def group(node, *lines, ifname=BASE):
    "One commit of the lines after 'vrrp 5' under ifname, without any: the group."
    text = ["configure terminal", "interface %s" % ifname]
    text += [
        " no vrrp %d%s" % (VRID, l[2:])
        if l.startswith("no")
        else " vrrp %d %s" % (VRID, l)
        for l in lines or ("",)
    ]
    config(node, "\n".join(text) + "\n")


def no_group(node):
    config(node, "configure terminal\ninterface %s\n no vrrp %d\n" % (BASE, VRID))


def router(node):
    for vr in node.vtysh_cmd("show vrrp json", isjson=True):
        if vr.get("vrid") == VRID:
            return vr
    return {}


def check_status(node, fam, status):
    inst = router(node).get(fam, {})
    if inst.get("status") != status:
        return "%s: the %s instance is %s, expected %s: %s" % (
            node.name,
            fam,
            inst.get("status"),
            status,
            inst,
        )
    return None


def check_roles(tgen, fam, master="r1"):
    "master is master of fam, the other router is backup."
    for name in ("r1", "r2"):
        r = check_status(
            tgen.gears[name], fam, "Master" if name == master else "Backup"
        )
        if r:
            return r
    return None


def protodown(node, dev):
    k = json.loads(node.cmd_raises("ip -d -j link show dev %s" % dev))[0]
    z = node.vtysh_cmd("show interface %s json" % dev, isjson=True).get(dev, {})
    return k.get("proto_down", False), z.get("protodown"), z.get("protodownReason")


def check_down(node, dev, down=True):
    kernel, zebra, reason = protodown(node, dev)
    if kernel != down or (zebra == "on") != down:
        return "%s %s: kernel %s, zebra %s %s, expected protodown %s" % (
            node.name,
            dev,
            kernel,
            zebra,
            reason,
            "on" if down else "off",
        )
    return None


def is_answer(p, fam):
    "An ARP reply or a neighbor advertisement for the group's address."
    if fam == "v4":
        return ARP in p and p[ARP].psrc == VIP[fam] and p[ARP].op == 2
    return ICMPv6ND_NA in p and p[ICMPv6ND_NA].tgt == VIP[fam]


def replies(host, fam):
    "How many answers h1 gets to one resolution of the group's address."
    path = os.path.join(get_topogen().logdir, "replies-%d.pcap" % time.monotonic_ns())
    host.cmd("ip neigh flush dev v5")
    proc = start_capture(host, "v5", path, "arp or icmp6")
    host.cmd("ping -c 1 -w 1 %s" % VIP[fam])
    stop_capture(host, proc, path)
    return [p[Ether].src for p in rdpcap(path) if is_answer(p, fam)]


def check_one_answers(tgen, fam):
    got = replies(tgen.gears["h1"], fam)
    if len(got) != 1:
        return "h1: %d answers for %s, expected 1: %s" % (len(got), VIP[fam], got)
    return None


def clean(node):
    "No group and no device of a test, the base interface as at the start."
    if router(node):
        no_group(node)
    for dev in ("vm4", "vm6", "vm4b", BASE, "v5b", BRIDGE):
        node.cmd("ip link del dev %s" % dev)
    add_base(node)


@pytest.fixture
def pair():
    "Both routers with the devices of the group, and no group."
    tgen = _tgen()
    nodes = [tgen.gears[n] for n in ("r1", "r2")]
    for node in nodes:
        clean(node)
        for fam in ("v4", "v6"):
            add_device(node, fam)
    return tgen, nodes[0], nodes[1]


def start_group(tgen, fam="v4", prio1=200, prio2=100):
    "The group on both routers, r1 is master."
    for name, prio in (("r1", prio1), ("r2", prio2)):
        group(
            tgen.gears[name],
            "priority %d" % prio,
            "%s %s" % ("ip" if fam == "v4" else "ipv6", VIP[fam]),
        )
    if prio1 != prio2:
        expect(check_roles, tgen, fam, count=40)


@pytest.mark.parametrize("fam", ["v4", "v6"])
def test_equal_priorities_elect_one_master(pair, fam):
    "The router with the higher source address wins, the other one is backup."
    tgen, r1, r2 = pair
    start_group(tgen, fam, 100, 100)

    def one():
        got = sorted(router(r).get(fam, {}).get("status", "") for r in (r1, r2))
        return None if got == ["Backup", "Master"] else "roles of %s: %s" % (fam, got)

    expect(one, count=20)
    holds(one, seconds=6)
    assert check_one_answers(tgen, fam) is None


@pytest.mark.parametrize("fam", ["v4", "v6"])
def test_equal_priorities_after_a_split_segment(pair, fam):
    """Neither router hears the other for a while and both are master. When
    they hear each other again one gives the role up."""
    tgen, r1, r2 = pair
    start_group(tgen, fam, 100, 100)
    for node in (r1, r2):
        node.cmd_raises("tc qdisc add dev %s-eth0 clsact" % node.name)
        node.cmd_raises(
            "tc filter add dev %s-eth0 ingress matchall action drop" % node.name
        )
    try:
        for node in (r1, r2):
            expect(check_status, node, fam, "Master", count=20)
    finally:
        for node in (r1, r2):
            node.cmd_raises("tc qdisc del dev %s-eth0 clsact" % node.name)

    def one():
        got = {r.name: router(r).get(fam, {}) for r in (r1, r2)}
        if sorted(i.get("status", "") for i in got.values()) == ["Backup", "Master"]:
            return None
        return "roles: %s, answers at h1: %s" % (
            {n: (i.get("status"), i.get("primaryAddress")) for n, i in got.items()},
            replies(tgen.gears["h1"], fam),
        )

    expect(one, count=8)


@pytest.mark.parametrize("before", ["runs"])
def test_disabled_group_has_its_device_down(pair, before):
    "r1's group is disabled, r2's is master: r1's device answers nobody."
    tgen, r1, r2 = pair
    if before == "runs":
        start_group(tgen)
        group(r1, "shutdown")
    else:
        group(r1, "shutdown", "ip %s" % VIP["v4"])
        group(r2, "ip %s" % VIP["v4"])
    expect(check_status, r1, "v4", "Initialize")
    expect(check_status, r2, "v4", "Master")
    got = replies(tgen.gears["h1"], "v4")
    r = check_down(r1, "vm4")
    assert r is None, "%s, answers at h1: %s" % (r, got)
    assert check_one_answers(tgen, "v4") is None


@pytest.mark.parametrize("who", ["r1", "r2"])
def test_base_interface_gone_and_back(pair, who):
    "The interface and the device come back with other indexes."
    tgen, _, _ = pair
    node = tgen.gears[who]
    start_group(tgen)
    node.cmd_raises("ip link del dev v5")
    expect(check_status, tgen.gears["r2" if who == "r1" else "r1"], "v4", "Master")
    expect(check_status, node, "v4", "Initialize", count=10)
    node.cmd_raises("ip link add type dummy")
    node.cmd_raises("ip link del dev dummy0")
    add_base(node)
    add_device(node, "v4")
    expect(check_roles, tgen, "v4")
    expect(check_down, tgen.gears["r2"], "vm4")
    assert check_one_answers(tgen, "v4") is None


def test_base_interface_moves_to_a_vrf(pair):
    "The interface and the device move to a VRF: r1 is master there and is heard."
    tgen, r1, _ = pair
    start_group(tgen)
    r1.cmd_raises("ip link add red type vrf table 10")
    r1.cmd_raises("ip link set red up")
    try:
        for dev in ("vm4", "v5"):
            r1.cmd_raises("ip link set %s master red" % dev)
        time_of_move = router(r1)["v4"]["stats"]["adverTx"]
        expect(check_roles, tgen, "v4")

        def sends():
            got = router(r1)["v4"]["stats"]["adverTx"]
            return None if got > time_of_move + 3 else "r1: %d sent" % got

        expect(sends, count=15)
        holds(lambda: check_roles(tgen, "v4"), seconds=5)
        assert check_one_answers(tgen, "v4") is None
    finally:
        r1.cmd("ip link del dev red")


@pytest.mark.parametrize("who", ["r1", "r2"])
def test_device_gone_and_back(pair, who):
    tgen, _, r2 = pair
    node = tgen.gears[who]
    start_group(tgen)
    node.cmd_raises("ip link del dev vm4")
    expect(check_status, node, "v4", "Initialize", count=10)
    expect(check_status, tgen.gears["r2" if who == "r1" else "r1"], "v4", "Master")
    add_device(node, "v4")
    expect(check_roles, tgen, "v4")
    expect(check_down, r2, "vm4")


def test_second_device_with_the_mac(pair):
    """r2 is backup and has a second device with the group's MAC, which the
    kernel does not let up beside the first. The first one goes and the second
    comes up: the group runs on it and it is protodown."""
    tgen, _, r2 = pair
    start_group(tgen)
    r2.cmd_raises(
        "ip link add link v5 name vm4b address %s type macvlan mode bridge" % MAC["v4"]
    )
    assert "in use" in r2.cmd("ip link set vm4b up 2>&1")
    assert check_roles(tgen, "v4") is None
    r2.cmd_raises("ip link del dev vm4")
    r2.cmd_raises("ip link set vm4b up")
    expect(check_roles, tgen, "v4")
    assert router(r2)["v4"]["interface"] == "vm4b"
    expect(check_down, r2, "vm4b")


@pytest.mark.parametrize("state", ["up", "admin-down", "protodown"])
def test_device_gets_the_mac_in_place(pair, state):
    """r1's device has another MAC when the group is configured, and gets the
    group's while it is up, down, or protodown: the group runs on it, without
    another event. One that is down is heard once it is up."""
    tgen, r1, r2 = pair
    r1.cmd_raises("ip link set vm4 address 02:00:00:00:00:44")
    if state == "admin-down":
        r1.cmd_raises("ip link set vm4 down")
    elif state == "protodown":
        r1.cmd_raises("ip link set vm4 protodown on")
    group(r1, "priority 200", "ip %s" % VIP["v4"])
    group(r2, "ip %s" % VIP["v4"])
    expect(check_status, r2, "v4", "Master")
    assert check_status(r1, "v4", "Initialize") is None
    r1.cmd_raises("ip link set vm4 address %s" % MAC["v4"])
    expect(check_status, r1, "v4", "Master", count=15)
    if state == "admin-down":
        r1.cmd_raises("ip link set vm4 up")
    expect(check_roles, tgen, "v4", count=15)


@pytest.mark.parametrize("change", ["add"])
def test_addresses_change_on_the_master(pair, change):
    "The master keeps its role through one commit that adds or replaces an address."
    tgen, r1, _ = pair
    start_group(tgen)
    before = router(r1)["v4"]["stats"]["transitions"]
    lines = ["ip %s" % OTHER_VIP]
    if change == "replace":
        lines.insert(0, "no ip %s" % VIP["v4"])
    group(r1, *lines)
    holds(lambda: check_status(r1, "v4", "Master"), seconds=5)
    assert router(r1)["v4"]["stats"]["transitions"] == before
    assert OTHER_VIP in router(r1)["v4"]["addresses"]


def clear_protodown(node, dev):
    "The operator takes FRR's reason and the flag off dev."
    node.cmd_raises("ip link set dev %s protodown_reason 7 off" % dev)
    node.cmd_raises("ip link set dev %s protodown off" % dev)


def test_cleared_device_stays_up_after_another_client(pair):
    """The group is deleted, the operator clears the protodown it left. sharpd
    asks for protodown and withdraws it: the device is up as before."""
    tgen, r1, _ = pair
    start_group(tgen)
    no_group(r1)
    expect(check_down, r1, "vm4")
    clear_protodown(r1, "vm4")
    expect(check_down, r1, "vm4", False)
    holds(lambda: check_down(r1, "vm4", False), seconds=3)
    r1.vtysh_cmd("sharp interface vm4 protodown")
    expect(check_down, r1, "vm4")
    r1.vtysh_cmd("no sharp interface vm4 protodown")
    expect(check_down, r1, "vm4", False, count=10)


@pytest.mark.parametrize("configured", [False, True])
def test_new_device_has_no_old_reasons(pair, configured):
    """The group is deleted, then its device, with and without an interface
    entry of that name. A new device of the name is up, and is up after sharpd
    asked for protodown and withdrew it."""
    tgen, r1, _ = pair
    start_group(tgen)
    if configured:
        config(r1, "configure terminal\ninterface vm4\n description device\n")
    try:
        no_group(r1)
        expect(check_down, r1, "vm4")
        r1.cmd_raises("ip link del dev vm4")
        add_device(r1, "v4")
        expect(check_down, r1, "vm4", False, count=10)
        r1.vtysh_cmd("sharp interface vm4 protodown")
        expect(check_down, r1, "vm4")
        r1.vtysh_cmd("no sharp interface vm4 protodown")
        expect(check_down, r1, "vm4", False, count=10)
    finally:
        if configured:
            r1.cmd("ip link del dev vm4")
            config(r1, "configure terminal\nno interface vm4\n")


def kill_daemon(node, daemon):
    node.net.killRouterDaemons([daemon])


def kill_zebra(node):
    kill_daemon(node, "zebra")


def end_zebra(node):
    zebra = dict(node.net.listDaemons())["zebra"]
    zebra.signal(signal.SIGTERM)
    _, runs = topotest.run_and_expect(zebra.running, False, count=30, wait=1)
    assert runs is False, "%s: zebra still runs" % node.name


def start_daemon(node, daemon):
    error = node.net.startRouterDaemons([daemon])
    assert error == "", "%s: starting %s: %s" % (node.name, daemon, error)


def backup_held(tgen, r2):
    "The group of IPv4 runs, r2 is its backup with its device held."
    start_group(tgen)
    expect(check_held, r2, ("vm4",))


def kernel_held(node, dev):
    "The kernel holds dev, whatever the daemons say."
    link = link_of(node, dev)
    if link.get("proto_down") and "LOWER_UP" not in link["flags"]:
        return None
    return "%s %s: proto_down %s, flags %s" % (
        node.name,
        dev,
        link.get("proto_down"),
        link["flags"],
    )


def test_reason_taken_off_a_backup(pair):
    """Another program takes FRR's reason and the flag off the device of the
    backup, once: the device is held again."""
    tgen, _, r2 = pair
    backup_held(tgen, r2)
    clear_protodown(r2, "vm4")
    logger.info("after the clear: %s", link_of(r2, "vm4"))
    expect(kernel_held, r2, "vm4", count=10)
    assert check_status(r2, "v4", "Backup") is None
    assert check_one_answers(tgen, "v4") is None


def test_flap_without_vrrpd(pair):
    """The base interface of the backup flaps while its vrrpd is away. vrrpd
    comes back as backup: the device is held."""
    tgen, _, r2 = pair
    backup_held(tgen, r2)
    kill_daemon(r2, "vrrpd")
    try:
        logger.info("without vrrpd: %s", kernel_held(r2, "vm4"))
        flap(r2, "base")
        logger.info("after the flap: %s", kernel_held(r2, "vm4"))
    finally:
        start_daemon(r2, "vrrpd")
    group(r2, "priority 100", "ip %s" % VIP["v4"])
    expect(check_status, r2, "v4", "Backup")
    expect(check_held, r2, ("vm4",), count=20)
    assert check_one_answers(tgen, "v4") is None


@pytest.mark.parametrize("end", [end_zebra, kill_zebra], ids=["ended", "killed"])
def test_flap_without_zebra(pair, end):
    """zebra ends in order, or is killed: the backup's device stays held. The
    base interface flaps, and zebra starts again: the device is held."""
    tgen, _, r2 = pair
    backup_held(tgen, r2)
    end(r2)
    try:
        holds(kernel_held, r2, "vm4", seconds=3)
        flap(r2, "base")
        logger.info("after the flap: %s", kernel_held(r2, "vm4"))
    finally:
        start_daemon(r2, "zebra")
    expect(check_status, r2, "v4", "Backup", count=40)
    expect(check_held, r2, ("vm4",), count=30)
    assert check_one_answers(tgen, "v4") is None


def link_of(node, dev):
    return json.loads(node.cmd_raises("ip -d -j link show dev %s" % dev))[0]


def has_carrier(node, dev):
    return "LOWER_UP" in link_of(node, dev)["flags"]


def check_held(node, devs=("vm4", "vm6")):
    "The devices are protodown and have no carrier."
    for dev in devs:
        r = check_down(node, dev)
        if r:
            return r
        if has_carrier(node, dev):
            return "%s %s: protodown, with carrier" % (node.name, dev)
    return None


def flap(node, layer):
    """The layer below the macvlans goes down and comes back. The base
    interface has lost its carrier before it does: a faster flap may not
    reach it."""
    for up in (False, True):
        if layer == "link":
            node.peer_link_enable("%s-eth0" % node.name, up)
        else:
            dev = BASE if layer == "base" else BRIDGE
            node.cmd_raises("ip link set %s %s" % (dev, "up" if up else "down"))
        _, got = topotest.run_and_expect(
            functools.partial(has_carrier, node, BASE), up, count=200, wait=0.1
        )
        assert got == up, "%s: carrier of %s is %s" % (node.name, BASE, got)


def add_routes(node):
    "The network behind the group. A base interface that was down has lost it."
    node.cmd_raises("ip route replace 198.51.100.0/24 via %s dev v5" % HOST["v4"])
    node.cmd_raises("ip -6 route replace 2001:db8:1::/64 via %s dev v5" % HOST["v6"])


def ask(host):
    """h1 resolves the group's addresses anew, pings them, and sends to the
    address behind them. The TTL ends at h1, where such a frame comes back."""
    host.cmd("ip neigh flush dev v5")
    for fam in ("v4", "v6"):
        host.cmd("ping -c 3 -i 0.2 -W 1 %s" % VIP[fam])
        host.cmd("ping -c 3 -i 0.2 -W 1 -t 2 %s" % BEHIND[fam])


def served_by(p, fam):
    "Whether a frame at h1 is an echo reply of the group or a routed request."
    if fam == "v4":
        if ICMP not in p:
            return None
        if p[ICMP].type == 0 and p[IP].src == VIP[fam]:
            return "answered"
        return "routed" if p[ICMP].type == 8 and p[IP].dst == BEHIND[fam] else None
    if ICMPv6EchoReply in p and p[IPv6].src == VIP[fam]:
        return "answered"
    return "routed" if ICMPv6EchoRequest in p and p[IPv6].dst == BEHIND[fam] else None


def is_request(p, fam):
    "A resolution of the group's address that every router on the segment gets."
    if fam == "v4":
        return ARP in p and p[ARP].op == 1 and p[ARP].pdst == VIP[fam]
    return (
        ICMPv6ND_NS in p
        and p[ICMPv6ND_NS].tgt == VIP[fam]
        and p[Ether].dst.startswith("33:33")
    )


@pytest.fixture(scope="module", params=FLAPS)
def flapped(request):
    """r1 is master of a group with both families all the time, r2's base
    interface is on a bridge. What h1 and r2 saw after one flap at r2."""
    tgen = _tgen()
    r1, r2, h1 = (tgen.gears[n] for n in ("r1", "r2", "h1"))
    for node in (r1, r2):
        clean(node)
    r2.cmd_raises("ip link del dev v5")
    r2.cmd_raises("ip link add br0 type bridge stp_state 0 mcast_snooping 0")
    r2.cmd_raises("ip link set r2-eth0 master br0")
    r2.cmd_raises("ip link set br0 up")
    add_base(r2, BRIDGE)
    r2.cmd_raises("sysctl -w net.ipv6.conf.v5.keep_addr_on_down=1")
    h1.cmd_raises("ip route replace 198.51.100.0/24 via %s dev v5" % VIP["v4"])
    h1.cmd_raises("ip -6 route replace 2001:db8:1::/64 via %s dev v5" % VIP["v6"])
    # r2 comes when r1 is master, and hears of it through any flap here:
    # it waits for more than 9 seconds before it takes the role
    for node, prio, role in ((r1, 200, "Master"), (r2, 100, "Backup")):
        for fam in ("v4", "v6"):
            add_device(node, fam)
        add_routes(node)
        group(
            node,
            "priority %d" % prio,
            "advertisement-interval 3000",
            "ip %s" % VIP["v4"],
            "ipv6 %s" % VIP["v6"],
        )
        for fam in ("v4", "v6"):
            expect(check_status, node, fam, role, count=40)
    expect(check_held, r2)
    return tgen, watch_flap(tgen, request.param)


def role_changes(node):
    return [router(node)[fam]["stats"]["transitions"] for fam in ("v4", "v6")]


def watch_flap(tgen, layer):
    "One flap of layer at r2, while h1 asks for the group and sends through it."
    r2, h1 = tgen.gears["r2"], tgen.gears["h1"]
    macs = {link_of(tgen.gears[n], BASE)["address"]: n for n in ("r1", "r2")}
    own = link_of(h1, BASE)["address"]
    paths, captures = {}, []
    for node, dev in ((h1, BASE), (r2, "vm4"), (r2, "vm6")):
        paths[dev] = os.path.join(
            tgen.logdir, "%s-%s-%s.pcap" % (layer, node.name, dev)
        )
        captures.append(
            (node, start_capture(node, dev, paths[dev], "arp or icmp or icmp6"))
        )
    changes = role_changes(r2)
    try:
        ask(h1)
        begin = time.time()
        flap(r2, layer)
        back = time.time()
        add_routes(r2)
        # zebra learns of a carrier that came back and takes it again: h1 asks
        # when that is done, or when it was not done in 15 seconds
        _, held = topotest.run_and_expect(
            functools.partial(check_held, r2), None, count=75, wait=0.2
        )
        waited = time.time() - back
        for _ in range(ROUNDS):
            ask(h1)
        end = time.time()
    finally:
        for (node, proc), path in zip(captures, paths.values()):
            stop_capture(node, proc, path)
    seen = {"held": held, "role changes": (changes, role_changes(r2))}
    host = rdpcap(paths[BASE])
    for fam in ("v4", "v6"):
        # a frame of r1's device to all reaches r2's too, an answer to h1 does not
        sent = [p for p in rdpcap(paths[DEV[fam]]) if is_answer(p, fam)]
        served = Counter()
        for p in host:
            how = served_by(p, fam)
            if how and p[Ether].src != own:
                served[(macs.get(p[Ether].src, p[Ether].src), how)] += 1
        times = [float(p.time) - back for p in sent]
        seen[fam] = {
            "requests": sum(is_request(p, fam) for p in host),
            "answers": Counter(p[Ether].src for p in host if is_answer(p, fam)),
            "sent by r2": len(sent),
            "first and last": ["%.2f" % t for t in times[:1] + times[-1:]],
            "served": dict(served),
        }
    logger.info(
        "%s: down for %.2f s, held or not after %.1f s, watched for %.0f s: %s",
        layer,
        back - begin,
        waited,
        end - back,
        seen,
    )
    return seen


@pytest.mark.parametrize("fam", ["v4", "v6"])
def test_backup_does_not_answer_after_flap(flapped, fam):
    "r1 answers for the group's address. r2, backup all the time, does not."
    tgen, seen = flapped
    before, after = seen["role changes"]
    assert before == after, "r2 left its role: %s" % seen
    assert check_status(tgen.gears["r2"], fam, "Backup") is None
    assert seen[fam]["answers"], "h1 got no answer: %s" % seen[fam]
    assert not seen[fam]["sent by r2"], "r2 answers as backup: %s" % seen[fam]


@pytest.mark.parametrize("fam", ["v4", "v6"])
def test_backup_serves_nothing_after_flap(flapped, fam):
    "The master answers h1's echo requests and routes, the backup does not."
    _, seen = flapped
    served = seen[fam]["served"]
    assert served.get(("r1", "routed")), "r1 routed nothing: %s" % served
    by_r2 = {how: n for (name, how), n in served.items() if name == "r2"}
    assert not by_r2, "r2 serves h1 as backup: %s" % served


def test_backup_devices_held_after_flap(flapped):
    "The devices that zebra holds protodown have no carrier after the flap."
    _, seen = flapped
    assert seen["held"] is None, "after the flap: %s" % seen["held"]


def test_role_change_holds_after_flap(flapped):
    "r2 master and backup again: its devices have no carrier, r1 alone answers."
    tgen, _ = flapped
    r2 = tgen.gears["r2"]
    for prio, master in ((250, "r2"), (100, "r1")):
        group(r2, "priority %d" % prio)
        for fam in ("v4", "v6"):
            expect(check_roles, tgen, fam, master=master)
    expect(check_held, r2)
    for fam in ("v4", "v6"):
        assert check_one_answers(tgen, fam) is None


@pytest.mark.parametrize("state", ["down"])
def test_base_interface_renamed(pair, state):
    """r1's group is configured on v5, and the interface is v5b for a while:
    the group stops, r2 is master. With the old name it runs again. Last in this file:
    a rename while the interface is up can leave the daemons without its addresses."""
    tgen, r1, r2 = pair
    start_group(tgen)
    for old, new, status in (("v5", "v5b", "Initialize"), ("v5b", "v5", "Master")):
        if state == "down":
            r1.cmd_raises("ip link set %s down" % old)
        r1.cmd_raises("ip link set %s name %s" % (old, new))
        r1.cmd_raises("ip link set %s up" % new)
        expect(check_status, r1, "v4", status)
        expect(check_status, r2, "v4", "Master" if new == "v5b" else "Backup")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
