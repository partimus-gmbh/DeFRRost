# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The topology of the VRRP group suites: r1 and r2 with a group of vrrpd on the
VLAN device v5 and the group's macvlans vm4 and vm6, and the host h1.
"""

import functools
import json
import os
import signal
import time

from scapy.all import rdpcap
from scapy.layers.inet6 import ICMPv6ND_NA
from scapy.layers.l2 import ARP, Ether

from lib import topotest
from lib.mgmt_edit import config
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import Topogen, get_topogen

CWD = os.path.dirname(os.path.realpath(__file__))
VRID = 5
BASE = "v5"
MAC = {"v4": "00:00:5e:00:01:05", "v6": "00:00:5e:00:02:05"}
DEV = {"v4": "vm4", "v6": "vm6"}
VIP = {"v4": "192.0.2.10", "v6": "2001:db8::10"}
HOST = {"v4": "192.0.2.100", "v6": "2001:db8::100"}
BRIDGE = "br0"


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


def start(mod):
    "The topology of the module, without a group."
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


def view(tgen, fam="v4"):
    "What each router says of its role and source, and who answers h1."
    out = {}
    for name in ("r1", "r2"):
        inst = router(tgen.gears[name]).get(fam, {})
        out[name] = (inst.get("status"), inst.get("primaryAddress"))
    return "%s, answers at h1: %s" % (out, replies(tgen.gears["h1"], fam))


def clean(node):
    "No group and no device of a test, the base interface as at the start."
    if router(node):
        no_group(node)
    for dev in ("vm4", "vm6", "vm4b", BASE, "v5b", BRIDGE):
        node.cmd("ip link del dev %s" % dev)
    add_base(node)


def fresh_pair():
    "Both routers with the devices of the group, and no group."
    tgen = get_topogen()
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


def clear_protodown(node, dev):
    "The operator takes FRR's reason and the flag off dev."
    node.cmd_raises("ip link set dev %s protodown_reason 7 off" % dev)
    node.cmd_raises("ip link set dev %s protodown off" % dev)


def kill_daemon(node, daemon):
    node.net.killRouterDaemons([daemon])


def kill_zebra(node):
    kill_daemon(node, "zebra")


def end_daemon(node, daemon):
    "daemon ends in order, as an operator stops it."
    proc = dict(node.net.listDaemons())[daemon]
    proc.signal(signal.SIGTERM)
    _, runs = topotest.run_and_expect(proc.running, False, count=30, wait=1)
    assert runs is False, "%s: %s still runs" % (node.name, daemon)


def end_zebra(node):
    end_daemon(node, "zebra")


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
