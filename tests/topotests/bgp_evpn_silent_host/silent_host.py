#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Traffic to a host that has been silent for a while.

The leaves of bgp_evpn_l3vni_way_out. leaf2 and leaf3 have an Ethernet segment
with hm, leaf1 has none. A host hs is at an ordinary port of leaf2, in the same
bridge domain as hm. It speaks once and is silent until leaf2's kernel does not
call its neighbor REACHABLE any more (45 s at most). Then the far leaf, leaf1,
sends to it for ten seconds:

- symmetric: leaf1 routes and has no bridge domain, with the prefix routes of the
  subnet and without them,
- asymmetric: leaf1 routes into its own part of the bridge domain,
- bridged: a host at leaf1 in the bridge domain sends, with the ARP suppression of
  leaf1's VXLAN device on.

hm, on the segment, is measured the same way.

A second host-side case needs no silence: hs answers each packet of leaf1. A packet
that is only forwarded is no word of the host for leaf2's kernel, so its neighbor
entry goes STALE all the same, and no packet may be lost for that.
"""

import json
import os
import re
import sys
import tempfile
import time

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_l3vni_way_out"))

# pylint: disable=C0413
import way_out as wo
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topolog import logger

HS = {4: "10.100.0.60", 6: "fd00:100::60"}
HM = {4: "10.100.0.50", 6: "fd00:100::50"}
HB = {4: "10.100.0.61", 6: "fd00:100::61"}
SUBNET = {4: "10.100.0.0/24", 6: "fd00:100::/64"}
CONNECTED = (
    "/frr-vrf:vrf[name='red']/frr-bgp:bgp/address-family/%s"
    "/redistribute[protocol='connected']"
)

# argv: device, seconds. The broadcast ARP requests for HS that arrive there.
ARP_COUNT = (
    "import socket, sys, time; "
    "s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)); "
    "s.bind((sys.argv[1], 0)); s.settimeout(0.2); n = 0; "
    "end = time.monotonic() + float(sys.argv[2])\n"
    "while time.monotonic() < end:\n"
    "    try: f = s.recv(200)\n"
    "    except socket.timeout: continue\n"
    "    n += f[:6] == bytes([255] * 6) and f[20:22] == bytes([0, 1])"
    " and f[38:42] == socket.inet_aton('10.100.0.60')\n"
    "print(n)"
)


# UDP and no ping: ping marks its packets (MSG_CONFIRM), the mark goes over a veth
# pair, and the kernel of the next node takes it for a word of the host
# argv: family, address
ECHO = (
    "import socket, sys\n"
    "s = socket.socket(getattr(socket, sys.argv[1]), socket.SOCK_DGRAM)\n"
    "s.bind((sys.argv[2], 7007))\n"
    "while True:\n"
    "    data, peer = s.recvfrom(100)\n"
    "    s.sendto(data, peer)\n"
)
# argv: family, address, how many, one each 0.1 s. On a busy host they leave later,
# but all of them leave: the count ends it, and then the last answer, or 5 s without
# all of them. The limit of a minute is there for a sender that hangs, it is an error
# and no loss. Printed are the number of each answer and when it came
SEND = (
    "import select, socket, sys, time\n"
    "s = socket.socket(getattr(socket, sys.argv[1]), socket.SOCK_DGRAM)\n"
    "s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'red')\n"
    "begin = last = time.monotonic(); n = 0; count = int(sys.argv[3])\n"
    "heard = set()\n"
    "while n < count or len(heard) < count and time.monotonic() < last + 5:\n"
    "    if time.monotonic() > begin + count / 10 + 60:\n"
    "        sys.exit('the sender hangs: %d of %d sent' % (n, count))\n"
    "    if n < count and time.monotonic() >= begin + n / 10:\n"
    "        n += 1\n"
    "        try: s.sendto(b'%d' % n, (sys.argv[2], 7007))\n"
    "        except OSError: pass\n"
    "        last = time.monotonic()\n"
    "    if select.select([s], [], [], 0.01)[0]:\n"
    "        try: got = int(s.recv(100))\n"
    "        except OSError: continue\n"
    "        heard.add(got)\n"
    "        print(got, time.time())\n"
)


def build_topo(tgen):
    ORIGINAL(tgen)
    for name, leaf, num in (("hs", "leaf2", 60), ("hb", "leaf1", 61)):
        tgen.add_host(name, "10.100.0.%d/24" % num, "via 10.100.0.%s" % leaf[-1])
        tgen.add_link(
            tgen.gears[leaf], tgen.gears[name], leaf + "-" + name, name + "-eth0"
        )


ORIGINAL = wo.build_topo


def config_dir(name, segment):
    "the leaves' configuration, without the segment if asked"
    out = tempfile.mkdtemp(prefix=name + "-")
    for leaf in wo.VTEPS:
        text = open(os.path.join(wo.CWD, leaf, "frr.conf"), encoding="utf-8").read()
        at = text.index("yang-config json\n") + len("yang-config json\n")
        tree = json.loads(text[at:])
        if not segment:
            tree["frr-services:services"].pop("ethernet-segment", None)
        os.mkdir(os.path.join(out, leaf))
        with open(os.path.join(out, leaf, "frr.conf"), "w", encoding="utf-8") as conf:
            conf.write(text[:at] + json.dumps(tree, indent=2) + "\n")
    return out


def start(name, segment=True):
    wo_build, wo_cwd = wo.build_topo, wo.CWD
    wo.build_topo, wo.CWD = build_topo, config_dir(name, segment)
    try:
        tgen = wo.start(name)
    finally:
        wo.build_topo, wo.CWD = wo_build, wo_cwd
    for name, leaf in (("hs", "leaf2"), ("hb", "leaf1")):
        host, node = tgen.gears[name], tgen.gears[leaf]
        ip = {"hs": HS, "hb": HB}[name]
        wo.run(
            host,
            f"ip link set {name}-eth0 addrgenmode none",
            f"ip -6 addr add {ip[6]}/64 dev {name}-eth0 nodad",
            f"ip -6 route replace default via fd00:100::{leaf[-1]}",
        )
        wo.run(
            node,
            f"ip link set {leaf}-{name} addrgenmode none",
            f"ip link set {leaf}-{name} master vb100 up",
        )
    for leaf in tgen.routers().values():
        # the kernel asks nobody by IPv6 for a forwarded packet without one
        num = leaf.name[-1]
        wo.run(leaf, f"ip address add fe80::{num}/64 dev br100 nodad")
        topotest.neigh_reachable_time(leaf, devs=["br100"])
        topotest.neigh_gc_stale_time(leaf, devs=["br100"])
        wo.run(leaf, "ip link set vb100 type bridge ageing_time 8640000")
        wo.run(leaf, "bridge link set dev vxlan100 neigh_suppress on")
    return tgen


def state(leaf, ip):
    "the state of leaf's neighbor for ip on br100, None without one"
    for row in json.loads(leaf.cmd_raises("ip -j neigh show dev br100") or "[]"):
        if row["dst"] == ip:
            return row["state"][0]
    return None


def speak(node, ips):
    "node asks both gateways of its leaf once"
    for ip in ips:
        ping = "ping -6" if ":" in ip else "ping"
        node.run(f"{ping} -c 2 -i 0.2 -W 1 {ip}")


def host_routes(leaf, ips):
    "which of the hosts leaf1's tenant has a route of its own for"
    return {
        v: bool(wo.zebra_route(leaf, "red", ip + ("/32" if v == 4 else "/128")))
        for v, ip in ips.items()
    }


def lost(node, ip, vrf=None):
    "of 100 echo requests in ten seconds, how many had no answer"
    ping = "ping -6" if ":" in ip else "ping"
    source = f"-I {vrf} " if vrf else ""
    _, out, _ = node.net.cmd_status(
        f"{ping} -c 100 -i 0.1 -W 1 {source}{ip}", warn=False
    )
    found = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", out)
    logger.info("%s: %s", ip, "\n".join(out.splitlines()[:2] + out.splitlines()[-2:]))
    # without a route ping sends nothing at all
    return int(found.group(1)) - int(found.group(2)) if found else 100


def silent(tgen, name, ips, leaves):
    """name speaks to its leaves, and then not until none of them calls it REACHABLE.
    One of the leaves hears it, the bond of a segment decides which."""
    node = tgen.gears[name]

    def heard():
        states = fresh()[1]
        return all("REACHABLE" in states[n :: len(ips)] for n in range(len(ips)))

    def fresh():
        speak(node, [f"10.100.0.{n[-1]}" for n in leaves])
        speak(node, [f"fd00:100::{n[-1]}" for n in leaves])
        return host_routes(tgen.gears["leaf3"], ips), [
            state(tgen.gears[n], ip) for n in leaves for ip in ips.values()
        ]

    _, got = topotest.run_and_expect(heard, True, count=60, wait=1)
    assert got, "%s is not heard: %s" % (name, fresh())
    begin = time.monotonic()
    while time.monotonic() - begin < 60:
        states = {n: [state(tgen.gears[n], ip) for ip in ips.values()] for n in leaves}
        if all(s != "REACHABLE" for of in states.values() for s in of):
            break
        topotest.sleep(1, "%s stays silent" % name)
    topotest.sleep(3, "the leaves tell each other")
    return states


def subnet(tgen, senders):
    "these of leaf2 and leaf3 send the prefix routes of the subnet"
    for name in ("leaf2", "leaf3"):
        advertised = name in senders
        for af in ("ipv4-unicast", "ipv6-unicast"):
            path = CONNECTED % af
            if advertised:
                edit_ok(
                    tgen.gears[name],
                    "merge",
                    path,
                    {"frr-bgp:redistribute": [{"protocol": "connected"}]},
                )
            else:
                edit_ok(tgen.gears[name], "remove", path)

    def there():
        return all(
            bool(wo.zebra_route(tgen.gears["leaf1"], "red", p)) == bool(senders)
            for p in SUBNET.values()
        )

    _, got = topotest.run_and_expect(there, True, count=60, wait=1)
    assert got, "the prefix routes of the subnet at leaf1"


RESULTS = []


def where_to(tgen, ip):
    "the way leaf1 takes to ip, and what the other leaves know of it"
    version = "-6" if ":" in ip else "-4"
    _, way, _ = tgen.gears["leaf1"].net.cmd_status(
        f"ip {version} route get {ip} vrf red", warn=False
    )
    return way.strip(), {n: state(tgen.gears[n], ip) for n in ("leaf2", "leaf3")}


def measure(tgen, what, name, ips, leaves, sender="leaf1", vrf="red"):
    def there():
        speak(tgen.gears[name], ["10.100.0.2", "fd00:100::2"])
        return host_routes(tgen.gears["leaf1"], ips)

    want = {v: True for v in ips}
    _, got = topotest.run_and_expect(there, want, count=60, wait=1)
    assert got == want, "leaf1 has no route of its own for %s: %s" % (name, got)
    fresh = {v: lost(tgen.gears[sender], ip, vrf) for v, ip in ips.items()}
    logger.info("RESULT %s, fresh: lost of 100: %s", what, fresh)
    assert not any(fresh.values()), "it is lost while %s speaks: %s" % (name, fresh)
    states = silent(tgen, name, ips, leaves)
    for ip in ips.values():
        logger.info("RESULT %s, way to %s: %s", what, ip, where_to(tgen, ip))
    routes = host_routes(tgen.gears["leaf1"], ips)
    result = {v: lost(tgen.gears[sender], ip, vrf) for v, ip in ips.items()}
    line = "RESULT %s: %s, leaf1 has its route %s, lost of 100: %s" % (
        what,
        states,
        routes,
        result,
    )
    RESULTS.append(line)
    logger.info(line)
    for ip in ips.values():
        logger.info("RESULT %s, afterwards %s: %s", what, ip, where_to(tgen, ip))
    return result


def no_domain(tgen):
    "leaf1 has no bridge domain from here on"
    wo.run(
        tgen.gears["leaf1"],
        "ip link del vxlan100 2>/dev/null || true",
        "ip link del vb100 2>/dev/null || true",
    )


def steady(tgen, what, version, seconds=100):
    """leaf1 sends to hs ten times a second, and hs answers each time. Returned are
    the gaps: the time of the last answer before and of the first one behind it, and
    how many packets had none. The log has the kernel's rows at the host's leaf,
    zebra's words to bgpd and leaf1's routes with their times."""
    ip, count = HS[version], 10 * seconds
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]

    def there():
        speak(tgen.gears["hs"], ["10.100.0.2", "fd00:100::2"])
        return host_routes(leaf1, {version: ip})[version]

    _, got = topotest.run_and_expect(there, True, count=60, wait=1)
    assert got, "leaf1 has no route of its own for %s" % ip
    family = "AF_INET6" if version == 6 else "AF_INET"
    echo = tgen.gears["hs"].popen([sys.executable, "-c", ECHO, family, ip])
    rows = leaf2.popen(f"ip -ts -{version} monitor neigh dev br100")
    routes = leaf1.popen(f"ip -ts -{version} monitor route")
    try:
        out = leaf1.net.cmd_raises([sys.executable, "-c", SEND, family, ip, str(count)])
    finally:
        heard = []
        for proc in (rows, routes, echo):
            proc.terminate()
            heard.append([l for l in proc.communicate()[0].splitlines() if ip in l])
    seen = [(int(l.split()[0]), float(l.split()[1])) for l in out.splitlines()]

    def clock(at):
        return time.strftime("%H:%M:%S", time.localtime(at)) + ("%.3f" % (at % 1))[1:]

    gaps = [
        (clock(t1), clock(t2), b - a - 1)
        for (a, t1), (b, t2) in zip(seen, seen[1:])
        if b - a > 1
    ]
    if not seen or seen[-1][0] < count - 1:
        gaps.append(("the end", "", count - (seen[-1][0] if seen else 0)))
    logger.info(
        "RESULT steady, %s, %s: %d of %d answered, gaps %s",
        what,
        ip,
        len(seen),
        count,
        gaps,
    )
    log = os.path.join(leaf2.gearlogdir, "zebra.log")
    words = leaf2.cmd_raises(
        f"grep -E 'Send MACIP (Add|Del).* IP {ip} ' {log} | tail -40"
    )
    for name, lines in (
        ("row at leaf2", heard[0]),
        ("route at leaf1", heard[1]),
        ("zebra of leaf2", words.splitlines()),
    ):
        for l in lines:
            logger.info("RESULT %s: %s", name, l)
    return gaps
