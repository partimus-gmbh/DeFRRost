#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The next hop groups of Ethernet segments in the kernel, against the segments'
peers.

leaf, pe1, pe2 and pe3 are VTEPs on the switch s1 with full mesh iBGP. Each has
the VLAN-aware bridge br0 with the VNI 100 in the VLAN 10 and the access port
p1. pe1, pe2 and pe3 have the segment es1, pe1 and pe2 have es2 too, pe3 alone has
es3, each a bond whose link a test takes away or gives. At rest es1 and es2 are up
at pe1 and pe2 and all is down at pe3, and pe1 has the host H1 behind es1 and H2
behind es2.

leaf is in no segment. Its kernel has a next hop for each VTEP, a group for each
segment with the next hops of its peers, and for a segment's MAC a row of the
VXLAN device that points to the group. In the mode "own" the VXLAN device
vxlan100 carries the VNI and no other, in the mode "svd" the single device vxlan0.

p1 and the links of the bonds have a peer in the router itself: what a host
behind the port would send is sent there.
"""

import json
import os
import subprocess
import sys
import time

from lib import topotest
from lib.common_config import kill_router_daemons
from lib.evpn_segment import carry_vni
from lib.topogen import Topogen
from lib.topolog import logger

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

ROUTERS = ("leaf", "pe1", "pe2", "pe3")
LO = {"pe1": "10.0.0.1", "pe2": "10.0.0.2", "pe3": "10.0.0.3", "leaf": "10.0.0.4"}
SEGMENTS = {
    "leaf": (),
    "pe1": ("es1", "es2"),
    "pe2": ("es1", "es2"),
    "pe3": ("es1", "es3"),
}
ESI = {
    "es1": "03:44:38:39:ff:ff:01:00:00:01",
    "es2": "03:44:38:39:ff:ff:02:00:00:02",
    "es3": "03:44:38:39:ff:ff:03:00:00:03",
}
H1, H2, H3 = ("00:00:5e:00:53:0%d" % i for i in (1, 2, 3))
MAC = {"es1": H1, "es2": H2, "es3": H3}
# the source of the frames send() counts
SOURCE = "00:00:5e:00:53:99"
FRAMES = 200
# the bits of a number that count, the others tell a group from a next hop
COUNT = 0xFFFFFF


def build_topo(tgen):
    "The routers on s1."
    switch = tgen.add_switch("s1")
    for name in ROUTERS:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


def run(router, *commands):
    "The commands, each has to succeed."
    for command in commands:
        router.cmd_raises(command)


def setup_router(router, mode, local):
    "br0 with its ports."
    single = mode == "svd"
    device = "vxlan0" if single else "vxlan100"
    # the port of a segment is held down on a device for one VNI
    own = "external vnifilter" if SEGMENTS[router.name] else "id 100"
    kind = "external" if single else own
    run(
        router,
        "ip link add br0 type bridge stp_state 0 vlan_filtering 1"
        " vlan_default_pvid 0 mcast_snooping 0 ageing_time 8640000",
        "ip link set br0 addrgenmode none",
        "ip link set br0 up",
        "ip link add p1 type veth peer name p1h",
        "ip link set p1h addrgenmode none",
        "ip link set p1h up",
        "ip link set p1 master br0 addrgenmode none",
        "ip link set p1 up",
        "bridge vlan add vid 10 dev p1",
    )
    for name in SEGMENTS[router.name]:
        run(
            router,
            "ip link add %s type bond mode active-backup miimon 50" % name,
            "ip link add %sm type veth peer name %sh" % (name, name),
            "ip link set %sh addrgenmode none" % name,
            "ip link set %sh up" % name,
            "ip link set %sm master %s" % (name, name),
            "ip link set %s master br0 addrgenmode none" % name,
            "ip link set %s up" % name,
            "bridge vlan add vid 10 dev %s" % name,
        )
        carrier(router, name, router.name != "pe3")
    run(
        router,
        "ip link add %s type vxlan %s dstport 4789 local %s nolearning"
        % (device, kind, local),
        "ip link set %s master br0 addrgenmode none" % device,
        "bridge link set dev %s learning off" % device,
    )
    if single:
        run(
            router,
            "bridge link set dev vxlan0 vlan_tunnel on",
            "bridge vlan add vid 10 dev vxlan0",
            "bridge vlan add vid 10 dev vxlan0 tunnel_info id 100",
        )
    elif SEGMENTS[router.name]:
        carry_vni(router, "vxlan100", 100, 10)
    else:
        run(router, "bridge vlan add vid 10 pvid untagged dev vxlan100")
    run(router, "ip link set %s up" % device)


def start(module, mode, local=None, options=None):
    """The topology with leaf in the mode. local has VTEP addresses other than the
    ones of lo, options has options of a router's daemons."""
    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()
    for name in ROUTERS:
        router = tgen.gears[name]
        address = (local or {}).get(name, LO[name])
        setup_router(router, mode if name == "leaf" else "own", address)
        daemons = [("bgpd", "--model")] + (options or {}).get(name, [])
        router.load_frr_config(extra_daemons=daemons)
    tgen.start_router()
    return tgen


def expect(check, what, count=30):
    "check() returns None within count seconds."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


def rests(check, looks=5):
    "A check: check() has returned None at this many looks in a row."
    good = []

    def again():
        result = check()
        if result is not None:
            good.clear()
            return result
        good.append(True)
        return None if len(good) >= looks else "%d looks" % len(good)

    return again


def carrier(router, segment, up):
    "The link of the segment's port."
    run(router, "ip link set %sm %s" % (segment, "up" if up else "down"))


SPEAK = """
import socket, struct, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((sys.argv[1], 0))
mac = bytes.fromhex(sys.argv[2].replace(":", ""))
s.send(mac + mac + struct.pack("!HHH", 0x8100, 10, 0x88B5) + bytes(46))
"""


def speak(router, port, mac):
    "The host with mac behind the port of router says something to itself."
    run(router, "python3 -c '%s' %sh %s" % (SPEAK, port, mac))


def known_at_both(pe1, pe2, segment):
    """A check: the segment's host speaks at pe1 and pe2, and pe1 has it on its own
    port and knows that pe2 has it too."""
    mac = MAC[segment]

    def check():
        for router in (pe1, pe2):
            speak(router, segment, mac)
        shown = pe1.vtysh_cmd("show evpn mac vni 100 mac %s json" % mac, isjson=True)
        entry = shown.get(mac, {})
        if entry.get("type") == "local" and entry.get("peerActive"):
            return None
        return "%s at pe1: %s" % (mac, entry)

    return check


#
# what zebra and the kernel have
#


def zebra_segment(router, segment):
    "zebra's segment, empty if none."
    shown = router.vtysh_cmd("show evpn es %s json" % ESI[segment], isjson=True)
    return shown if isinstance(shown, dict) and shown.get("esi") else {}


def zebra_peers(router, segment):
    "The VTEPs zebra has for the segment."
    vteps = zebra_segment(router, segment).get("vteps", [])
    return sorted(v["vtep"] for v in vteps)


def next_hops(router):
    "The kernel's next hops and groups by number."
    return {n["id"]: n for n in json.loads(router.cmd_raises("ip -j nexthop show"))}


def text_of(thing, things):
    "The addresses of a group's members, or what it is if it is none."
    if thing is None:
        return None
    if "group" not in thing:
        return "no group: %s" % json.dumps(thing)
    members = (things.get(m["id"], {}) for m in thing["group"])
    return sorted(m.get("gateway", "?") for m in members)


def kernel_peers(router, segment):
    "The VTEPs in the kernel's group with the segment's number, None without it."
    number = zebra_segment(router, segment).get("nexthopGroup")
    things = next_hops(router)
    return text_of(things.get(number), things)


def kernel_row(router, mac):
    "The number of the group the VXLAN device's row of mac points to, or None."
    for row in json.loads(router.cmd_raises("bridge -j fdb show")):
        if row["mac"] == mac and "nhid" in row:
            return row["nhid"]
    return None


def segment_is(router, segment, *names, mac=None):
    """A check: the segment has these peers at zebra, their addresses are what the
    kernel's group has, and the row of its host points to that group."""
    want = sorted(LO.get(name, name) for name in names)

    def check():
        known, there = zebra_peers(router, segment), kernel_peers(router, segment)
        number = zebra_segment(router, segment).get("nexthopGroup")
        row = kernel_row(router, mac or MAC[segment])
        if (known, there, row) == (want, want, number):
            return None
        return "peers at zebra %s, in the kernel's group %s %s, the row's group %s" % (
            known,
            number,
            there,
            row,
        )

    return check


def number_of(router, segment):
    "The number of the segment's group."
    number = zebra_segment(router, segment).get("nexthopGroup")
    assert number, "%s has no number for %s" % (router.name, segment)
    return number


def next_hop_to(router, name):
    "The number of the kernel's FDB next hop to a VTEP."
    for number, thing in next_hops(router).items():
        if thing.get("gateway") == LO[name] and "fdb" in thing:
            return number
    raise AssertionError("no FDB next hop to %s: %s" % (name, next_hops(router)))


def delete_next_hop(router, *numbers):
    "Another program deletes next hops or groups."
    run(router, *("ip nexthop del id %d" % number for number in numbers))


#
# frames
#

SEND = """
import json, select, socket, struct, sys
out = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
out.bind(("p1h", 0))
see = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
see.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
see.bind((sys.argv[1], 3))
dst, src = (bytes.fromhex(m.replace(":", "")) for m in sys.argv[2:4])
count = int(sys.argv[4])
for i in range(count):
    head = struct.pack("!BBHHHBBH", 0x45, 0, 48, i, 0, 64, 17, 0)
    address = socket.inet_aton("198.51.100.1") + socket.inet_aton("203.0.113.1")
    udp = struct.pack("!HHHH", 1024 + i, 9, 28, 0)
    tag = struct.pack("!HHH", 0x8100, 10, 0x0800)
    out.send(dst + src + tag + head + address + udp + bytes(20))
to = {}
while select.select([see], [], [], 0.5)[0]:
    data = see.recv(4096)
    if data[12:14] == bytes([8, 0]) and data[23] == 17 and data[56:62] == src:
        vtep = socket.inet_ntoa(data[30:34])
        to[vtep] = to.get(vtep, 0) + 1
print(json.dumps(to))
"""


def send(router, mac):
    """FRAMES frames, each a flow of its own, from a host behind p1 of the router to
    mac: how many copies it sends to which VTEP."""
    out = router.cmd_raises(
        "python3 -c '%s' %s-eth0 %s %s %d" % (SEND, router.name, mac, SOURCE, FRAMES)
    )
    to = json.loads(out)
    logger.info("%d frames to %s: %s", FRAMES, mac, to)
    return to


def reach(router, mac, *names):
    "Each frame to mac goes to one of these VTEPs, and each of them gets some."
    to = send(router, mac)
    want = sorted(LO[name] for name in names)
    assert (sorted(to), sum(to.values())) == (
        want,
        FRAMES,
    ), "%d frames to %s, wanted each to one of %s, copies sent: %s" % (
        FRAMES,
        mac,
        want,
        to,
    )


def expect_reached(check, what, router, mac, *names, count=30):
    """check() returns None within count seconds, and then each frame to mac goes to
    one of these VTEPs. If it does not, tell where the frames go instead."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    if result is not None:
        to = send(router, mac)
        raise AssertionError(
            "%s: %s. Copies sent of %d frames to %s: %s"
            % (what, result, FRAMES, mac, to)
        )
    reach(router, mac, *names)


#
# the state at rest
#

REST = {"pe1": True, "pe2": True, "pe3": False}


def at_rest(tgen):
    "A check: leaf has es1 and es2 with pe1 and pe2, and both hosts."
    leaf, pe1 = tgen.gears["leaf"], tgen.gears["pe1"]

    def check():
        for segment in ("es1", "es2"):
            speak(pe1, segment, MAC[segment])
            result = segment_is(leaf, segment, "pe1", "pe2")()
            if result:
                return "%s: %s" % (segment, result)
        return None

    return check


def rest(tgen):
    """The state at rest. If a test has left leaf's kernel otherwise, all segments
    end and start again: that makes their next hops and groups anew."""
    links = [(n, s) for n, segments in SEGMENTS.items() for s in segments]
    for name, segment in links:
        carrier(tgen.gears[name], segment, REST[name])
    _, result = topotest.run_and_expect(at_rest(tgen), None, count=20, wait=1)
    if result is None:
        return
    logger.info("the segments start again: %s", result)
    for name, segment in links:
        carrier(tgen.gears[name], segment, False)
    leaf = tgen.gears["leaf"]

    def ended():
        there = [segment for segment in ESI if zebra_segment(leaf, segment)]
        return "leaf has %s" % there if there else None

    expect(ended, "all segments end", 60)
    left = [i for i, n in next_hops(leaf).items() if "fdb" in n or i > COUNT]
    if left:
        leaf.cmd("; ".join("ip nexthop del id %d" % i for i in left))
    for name, segment in links:
        carrier(tgen.gears[name], segment, REST[name])
    expect(at_rest(tgen), "the state at rest", 60)


#
# restarts
#


def start_daemon(router, daemon, options=""):
    "The daemon as the harness starts it, without waiting for mgmtd."
    run(
        router,
        "cd %s && /usr/lib/frr/%s %s --command-log-always --log file:%s.log"
        " --log-level debug -d </dev/null >/dev/null 2>&1"
        % (router.gearlogdir, daemon, options, daemon),
    )


def load_classic(router, daemon="zebra"):
    "What tools/frrcommon.sh does after it started one daemon."

    def check():
        status, out, err = router.net.cmd_status(
            "vtysh -b -d %s" % daemon, warn=False, stderr=subprocess.PIPE
        )
        return "%s %s %s" % (status, out, err) if status else None

    _, result = topotest.run_and_expect(check, None, count=300, wait=0.1)
    assert result is None, "%s takes no configuration: %s" % (daemon, result)


def kill(router, *daemons):
    "The daemons end without a word."
    kill_router_daemons(router.tgen, router.name, list(daemons), save_config=False)


def stays(check, what, seconds=5):
    "check() returns None at every look for this many seconds, one a second."
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = check()
        assert result is None, "%s did not stay: %s" % (what, result)
        time.sleep(1)
