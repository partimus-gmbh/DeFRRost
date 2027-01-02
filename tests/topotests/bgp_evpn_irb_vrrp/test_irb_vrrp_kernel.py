#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The kernel behaviour that a backup's dataplane rests on, without FRR.

No daemon runs. One node kb carries what a backup of a vrrp set has: a
VLAN-aware bridge br0 with an access port p1 (host h1) and a fabric port
p2 toward the master's direction (node m, learning off as on a VXLAN
port), the SVI vlan100 in VRF red, and on it the set's devices, bridge
mode macvlans gw4 (00:00:5e:00:01:02, 10.0.0.254/32) and gw6
(00:00:5e:00:02:02, fe80::254 and 2001:db8:100::254/128). An uplink up0
in the VRF leads to h3 in another subnet. h1 sends echo requests to h3
with the gateway's MAC as destination. What reaches h3 is what kb
routed. What reaches m is the bridged copy toward the master.

Every case runs in the three states the bridge can hold for the shared
MAC: no entry, the operator's `self local` entry on br0, and a sticky
static entry toward p2 (zebra's install of the master's route).

- Served (nothing applied): kb routes both families. This is the
  baseline that makes the other cases meaningful.
- Protodown on the devices: kb still routes both families in every
  state, because the bridge is promiscuous and passes the frame up, the
  macvlan takes it while it is open, and IP input does not check the
  carrier. The devices send nothing and answer no ARP or neighbor
  solicitation.
- A clsact qdisc on the SVI with one flower filter per MAC, both at one
  preference, protocol all, two handles, `dst_mac MAC action drop`: kb
  routes nothing in every state, the bridged copy toward m is untouched,
  advertisements from the fabric reach a socket on the SVI, and kb's own
  traffic and the devices' sends pass. Removing one handle opens only its
  MAC. A second protocol at that preference, a second clsact, and the
  removal of a filter that is not there are refused and leave what is
  installed as it was. The qdisc stays when its last filter goes.

The kernel version is logged first: the module is the check to run on a
new kernel.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen
from lib.topolog import logger

V4 = "00:00:5e:00:01:02"
V6 = "00:00:5e:00:02:02"
SVIMAC = "02:00:00:00:01:00"
PREF = 16
HANDLE = {V4: 0x5E000102, V6: 0x5E000202}
FDB_STATES = ("none", "local", "sticky")

# Raw socket helper, run in a node as `python3 -I -S -c HELPER CMD ...`.
#   recv FAM DEV: join the VRRP group on DEV with a raw IPPROTO_VRRP
#       socket bound to DEV, print "ready", then count what arrives until
#       one frame or 2 s, print "rx N".
#   tx FAM DEV SRCMAC SRCIP: send one VRRP-like multicast frame from DEV.
#   resolve FAM DEV SRCIP IP: one ARP request or neighbor solicitation
#       for IP, print the sender MAC of every reply within 0.5 s.
HELPER = r"""
import select, socket, struct, sys, time


def mac(s):
    return bytes.fromhex(s.replace(":", ""))


def macstr(b):
    return ":".join("%02x" % x for x in b)


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def hwaddr(dev):
    with open("/sys/class/net/%s/address" % dev) as f:
        return mac(f.read().strip())


def vrrp_frame(fam, srcmac, srcip):
    payload = struct.pack("!BBBBH", 0x31, 2, 100, 1, 100) + b"\0\0"
    if fam == "4":
        payload += socket.inet_aton("10.0.0.254")
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0,
                          255, 112, 0, socket.inet_aton(srcip),
                          socket.inet_aton("224.0.0.18"))
        hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
        return mac("01:00:5e:00:00:12") + mac(srcmac) + b"\x08\x00" + hdr + payload
    payload += socket.inet_pton(socket.AF_INET6, "fe80::254")
    hdr = struct.pack("!IHBB16s16s", 0x60000000, len(payload), 112, 255,
                      socket.inet_pton(socket.AF_INET6, srcip),
                      socket.inet_pton(socket.AF_INET6, "ff02::12"))
    return mac("33:33:00:00:00:12") + mac(srcmac) + b"\x86\xdd" + hdr + payload


def packet_socket(dev):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((dev, 0))
    return s


def recv(fam, dev):
    idx = socket.if_nametoindex(dev)
    if fam == "4":
        r = socket.socket(socket.AF_INET, socket.SOCK_RAW, 112)
        mreq = socket.inet_aton("224.0.0.18") + socket.inet_aton("0.0.0.0")
        r.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                     mreq + struct.pack("@i", idx))
    else:
        r = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 112)
        mreq = socket.inet_pton(socket.AF_INET6, "ff02::12")
        r.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
                     mreq + struct.pack("@I", idx))
    r.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
    print("ready", flush=True)
    n = 0
    end = time.time() + 2.0
    while n == 0 and time.time() < end:
        if select.select([r], [], [], max(0, end - time.time()))[0]:
            r.recv(2048)
            n += 1
    print("rx %d" % n)


def tx(fam, dev, srcmac, srcip):
    packet_socket(dev).send(vrrp_frame(fam, srcmac, srcip))
    print("sent")


def resolve(fam, dev, srcip, ip):
    s = packet_socket(dev)
    me = hwaddr(dev)
    if fam == "4":
        arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, me,
                          socket.inet_aton(srcip), b"\0" * 6,
                          socket.inet_aton(ip))
        s.send(b"\xff" * 6 + me + b"\x08\x06" + arp)
    else:
        tgt = socket.inet_pton(socket.AF_INET6, ip)
        snm = socket.inet_pton(socket.AF_INET6, "ff02::1:ff00:0")[:13] + tgt[13:]
        src = socket.inet_pton(socket.AF_INET6, srcip)
        icmp = struct.pack("!BBHI16s", 135, 0, 0, 0, tgt) + b"\x01\x01" + me
        ph = src + snm + struct.pack("!I3xB", len(icmp), 58)
        icmp = icmp[:2] + struct.pack("!H", csum(ph + icmp)) + icmp[4:]
        hdr = struct.pack("!IHBB16s16s", 0x60000000, len(icmp), 58, 255, src, snm)
        s.send(b"\x33\x33" + snm[12:] + me + b"\x86\xdd" + hdr + icmp)
    seen = []
    end = time.time() + 0.5
    while time.time() < end:
        if not select.select([s], [], [], max(0, end - time.time()))[0]:
            continue
        f, addr = s.recvfrom(2048)
        if addr[2] == socket.PACKET_OUTGOING:
            continue
        et = f[12:14]
        if fam == "4" and et == b"\x08\x06" and f[20:22] == b"\x00\x02":
            seen.append(macstr(f[22:28]))
        if fam == "6" and et == b"\x86\xdd" and f[20] == 58 and f[54] == 136:
            seen.append(macstr(f[6:12]))
    print(" ".join(seen) if seen else "none")


{"recv": recv, "tx": tx, "resolve": resolve}[sys.argv[1]](*sys.argv[2:])
"""

# The echo requests of measure() by their MAC and the advertisements by the MAC
# they leave from. Not every frame: the kernels' neighbor discovery sends to and
# from the same MACs whenever an entry gets old.
COUNTERS = """
table netdev cnt {
    chain in {
        type filter hook ingress device eth0 priority 0;
        ether daddr %s icmp type echo-request counter name d4
        ether daddr %s icmpv6 type echo-request counter name d6
        ether saddr %s ip protocol 112 counter name s4
        ether saddr %s ip6 nexthdr 112 counter name s6
    }
    counter d4 {}
    counter d6 {}
    counter s4 {}
    counter s6 {}
}
""" % (
    V4,
    V6,
    V4,
    V6,
)


def build_topo(tgen):
    for name in ("kb", "h1", "h3", "m"):
        tgen.add_router(name)
    tgen.add_link(tgen.gears["kb"], tgen.gears["h1"], "p1", "eth0")
    tgen.add_link(tgen.gears["kb"], tgen.gears["m"], "p2", "eth0")
    tgen.add_link(tgen.gears["kb"], tgen.gears["h3"], "up0", "eth0")


def setup_kb(kb):
    for cmd in (
        "sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1",
        "sysctl -qw net.ipv6.conf.default.accept_dad=0",
        "ip link add red type vrf table 10",
        "ip link set red up",
        "ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0"
        " stp_state 0 mcast_snooping 0",
        "ip link set br0 address 02:00:00:00:00:01 addrgenmode none",
        "ip link set p1 master br0",
        "bridge vlan add dev p1 vid 100 pvid untagged",
        "ip link set p1 up",
        "ip link set p2 master br0",
        "bridge vlan add dev p2 vid 100 pvid untagged",
        "bridge link set dev p2 learning off",
        "ip link set p2 up",
        "bridge vlan add dev br0 vid 100 self",
        "ip link set br0 up",
        "ip link add link br0 name vlan100 address %s type vlan id 100" % SVIMAC,
        "ip link set vlan100 master red",
        "ip addr add 10.0.0.2/24 dev vlan100",
        "ip addr add 2001:db8:100::2/64 dev vlan100 nodad",
        "sysctl -qw net.ipv4.conf.vlan100.arp_ignore=1",
        "ip link set vlan100 up",
    ):
        kb.cmd_raises(cmd)


def setup_gw(kb):
    for dev, vmac in (("gw4", V4), ("gw6", V6)):
        kb.cmd_raises("ip link add link vlan100 name %s type macvlan mode bridge" % dev)
        kb.cmd_raises("ip link set %s address %s addrgenmode none" % (dev, vmac))
        kb.cmd_raises("ip link set %s master red" % dev)
        kb.cmd_raises("sysctl -qw net.ipv4.conf.%s.arp_ignore=1" % dev)
        kb.cmd_raises("ip link set %s up" % dev)
    kb.cmd_raises("ip addr add 10.0.0.254/32 dev gw4")
    kb.cmd_raises("ip addr add fe80::254/64 dev gw6 nodad")
    kb.cmd_raises("ip addr add 2001:db8:100::254/128 dev gw6 nodad")
    kb.cmd_raises("ip link set up0 master red")
    kb.cmd_raises("ip addr add 10.1.0.1/24 dev up0")
    kb.cmd_raises("ip addr add 2001:db8:1::1/64 dev up0 nodad")
    kb.cmd_raises("ip link set up0 up")


def setup_hosts(tgen):
    h1, h3, m = tgen.gears["h1"], tgen.gears["h3"], tgen.gears["m"]
    for cmd in (
        "ip link set eth0 up",
        "ip addr add 10.0.0.10/24 dev eth0",
        "ip addr add 2001:db8:100::10/64 dev eth0 nodad",
        "ip route add default via 10.0.0.254",
        "ip -6 route add default via 2001:db8:100::254 dev eth0 onlink",
        "ip neigh replace 10.0.0.254 lladdr %s dev eth0 nud permanent" % V4,
        "ip neigh replace 2001:db8:100::254 lladdr %s dev eth0 nud permanent" % V6,
    ):
        h1.cmd_raises(cmd)
    for cmd in (
        "ip link set eth0 up",
        "ip addr add 10.1.0.3/24 dev eth0",
        "ip addr add 2001:db8:1::3/64 dev eth0 nodad",
        "ip route add default via 10.1.0.1",
        "ip -6 route add default via 2001:db8:1::1 dev eth0 onlink",
    ):
        h3.cmd_raises(cmd)
    m.cmd_raises("sysctl -qw net.ipv6.conf.all.disable_ipv6=1")
    m.cmd_raises("ip link set eth0 up")
    m.cmd_raises("nft -f -", stdin=COUNTERS)


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    kb = tgen.gears["kb"]
    setup_kb(kb)
    # the bridge's promiscuity before the gateway devices exist: the SVI
    # alone, its MAC differing from the bridge's, puts it on the unicast
    # list
    tgen.promisc_svi_only = promiscuity(kb, "br0")
    setup_gw(kb)
    setup_hosts(tgen)
    yield tgen
    tgen.stop_topology()


def helper(node, *args):
    rc, out, err = node.net.cmd_status(
        [sys.executable, "-I", "-S", "-c", HELPER, *args]
    )
    assert rc == 0, "helper %s on %s: %s" % (args, node.name, err)
    return out.strip()


def link(node, dev):
    return json.loads(node.cmd_raises("ip -d -s -j link show dev %s" % dev))[0]


def promiscuity(node, dev):
    return link(node, dev).get("promiscuity")


def counter(m, name):
    out = json.loads(m.cmd_raises("nft -j list counter netdev cnt %s" % name))
    for obj in out["nftables"]:
        if "counter" in obj:
            return obj["counter"]["packets"]
    raise AssertionError("no counter %s in %s" % (name, out))


def echos(h3, fam):
    "Echo requests h3 received, from its namespace's SNMP counters."
    if fam == 4:
        lines = h3.cmd_raises("cat /proc/net/snmp").splitlines()
        heads = [line.split() for line in lines if line.startswith("Icmp:")]
        return int(heads[1][heads[0].index("InEchos")])
    for line in h3.cmd_raises("cat /proc/net/snmp6").splitlines():
        f = line.split()
        if f and f[0] == "Icmp6InEchos":
            return int(f[1])
    raise AssertionError("no Icmp6InEchos on h3")


def fdb_state(kb, state):
    "Bring the bridge's entries for both shared MACs into state."
    for vmac in (V4, V6):
        kb.net.cmd_status("bridge fdb del %s dev br0 self vlan 100" % vmac, warn=False)
        kb.net.cmd_status("bridge fdb del %s dev p2 master vlan 100" % vmac, warn=False)
        if state == "local":
            kb.cmd_raises("bridge fdb replace %s dev br0 self local vlan 100" % vmac)
        elif state == "sticky":
            kb.cmd_raises(
                "bridge fdb replace %s dev p2 master static sticky vlan 100" % vmac
            )


def measure(tgen, expect):
    """Ten echo requests per family from h1 to h3 through the gateway MAC.
    expect maps routed4, routed6 (what reached h3, so what kb routed) and
    master4, master6 (those to the shared MAC that reached m, the bridged
    copy) to the count expected. Polls until the counts match, the ping's
    reply wait bounds the zero counts."""
    h1, h3, m = tgen.gears["h1"], tgen.gears["h3"], tgen.gears["m"]
    base = {
        "routed4": echos(h3, 4),
        "routed6": echos(h3, 6),
        "master4": counter(m, "d4"),
        "master6": counter(m, "d6"),
    }
    h1.net.cmd_status("ping -q -c 10 -i 0.01 -W 0.1 10.1.0.3", warn=False)
    h1.net.cmd_status("ping -6 -q -c 10 -i 0.01 -W 0.1 2001:db8:1::3", warn=False)

    def _counts():
        now = {
            "routed4": echos(h3, 4),
            "routed6": echos(h3, 6),
            "master4": counter(m, "d4"),
            "master6": counter(m, "d6"),
        }
        return {k: now[k] - base[k] for k in base}

    _, got = topotest.run_and_expect(_counts, expect, count=10, wait=0.2)
    return got


def expected(state, routed, mac_routed=None):
    """Counts for an FDB state: routed is what kb routes for both MACs,
    mac_routed overrides it per family. The bridged copy reaches m unless
    the local entry keeps the frame on br0."""
    r4 = routed if mac_routed is None else mac_routed[V4]
    r6 = routed if mac_routed is None else mac_routed[V6]
    to_master = 0 if state == "local" else 10
    return {
        "routed4": 10 if r4 else 0,
        "routed6": 10 if r6 else 0,
        "master4": to_master,
        "master6": to_master,
    }


def check_states(tgen, what, routed, mac_routed=None):
    kb = tgen.gears["kb"]
    for state in FDB_STATES:
        fdb_state(kb, state)
        want = expected(state, routed, mac_routed)
        got = measure(tgen, want)
        logger.info("%s fdb=%s: %s", what, state, got)
        assert got == want, "%s, fdb %s: got %s, expected %s" % (
            what,
            state,
            got,
            want,
        )
    fdb_state(kb, "none")


def filters(kb):
    "zebra-shaped entries of the SVI's ingress: {handle: (pref, proto, dst)}."
    out = json.loads(kb.cmd_raises("tc -j filter show dev vlan100 ingress") or "[]")
    found = {}
    for f in out:
        opts = f.get("options")
        if not opts or "handle" not in opts:
            continue
        drop = [
            a
            for a in opts.get("actions", [])
            if a.get("kind") == "gact"
            and a.get("control_action", {}).get("type") == "drop"
        ]
        handle = opts["handle"]
        if isinstance(handle, str):
            handle = int(handle, 0)
        found[handle] = (
            f.get("pref"),
            f.get("protocol"),
            opts.get("keys", {}).get("dst_mac"),
            len(drop),
        )
    return found


def qdiscs(kb):
    out = json.loads(kb.cmd_raises("tc -j qdisc show dev vlan100"))
    return [q.get("kind") for q in out]


def add_filter(kb, vmac):
    kb.cmd_raises(
        "tc filter add dev vlan100 ingress pref %d handle 0x%x protocol all"
        " flower dst_mac %s action drop" % (PREF, HANDLE[vmac], vmac)
    )


def del_filter(kb, vmac):
    return kb.net.cmd_status(
        "tc filter del dev vlan100 ingress pref %d handle 0x%x protocol all"
        " flower" % (PREF, HANDLE[vmac]),
        warn=False,
    )[0]


def reset(kb):
    "Back to the served state: no protodown, no filter, no FDB entry."
    for dev in ("gw4", "gw6"):
        kb.cmd_raises("ip link set %s protodown off" % dev)
    kb.net.cmd_status("tc qdisc del dev vlan100 clsact", warn=False)
    fdb_state(kb, "none")


def ping_from_kb(kb):
    out = {}
    for fam, dst in ((4, "10.0.0.10"), (6, "2001:db8:100::10")):
        rc, _, _ = kb.net.cmd_status(
            "ping -%d -q -c 3 -i 0.05 -W 1 -I red %s" % (fam, dst), warn=False
        )
        out[fam] = rc
    return out


def advert_to_svi(tgen, fam):
    """One VRRP advertisement from the fabric (source the shared MAC) to a
    socket bound to the SVI, as vrrpd's receive socket is."""
    kb, m = tgen.gears["kb"], tgen.gears["m"]
    vmac, sip = (V4, "10.0.0.1") if fam == 4 else (V6, "fe80::1")
    p = kb.popen(
        [sys.executable, "-I", "-S", "-c", HELPER, "recv", str(fam), "vlan100"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert p.stdout.readline().strip() == "ready", p.stderr.read()
    helper(m, "tx", str(fam), "eth0", vmac, sip)
    out, err = p.communicate(timeout=10)
    assert p.returncode == 0, err
    return out.strip()


def device_sends(tgen):
    "One advertisement sent from each device: how many reached m."
    kb, m = tgen.gears["kb"], tgen.gears["m"]
    s4, s6 = counter(m, "s4"), counter(m, "s6")
    helper(kb, "tx", "4", "gw4", V4, "10.0.0.2")
    helper(kb, "tx", "6", "gw6", V6, "fe80::254")
    want = (1, 1)

    def _sent():
        return (counter(m, "s4") - s4, counter(m, "s6") - s6)

    _, got = topotest.run_and_expect(_sent, want, count=10, wait=0.1)
    return got


def answers(tgen):
    "Who answers h1's ARP request and neighbor solicitation for the gateway."
    h1 = tgen.gears["h1"]
    return (
        helper(h1, "resolve", "4", "eth0", "10.0.0.10", "10.0.0.254"),
        helper(h1, "resolve", "6", "eth0", "2001:db8:100::10", "2001:db8:100::254"),
    )


def test_kernel_version(tgen):
    "Log the kernel, then the cause of the copy: the bridge is promiscuous."
    kb = tgen.gears["kb"]
    version = kb.cmd_raises("uname -r").strip()
    logger.info("kernel under test: %s", version)
    print("kernel under test: %s" % version)
    assert tgen.promisc_svi_only == 1, "br0 with the SVI only is not promiscuous"
    assert promiscuity(kb, "br0") == 1, "br0 with the devices up is not promiscuous"


def test_served(tgen):
    "Nothing applied: kb routes both families in every FDB state."
    reset(tgen.gears["kb"])
    check_states(tgen, "served", routed=True)


def test_protodown_routes(tgen):
    """Protodown on both devices: kb still routes both families in every
    FDB state, while the devices send nothing and answer for nothing."""
    kb = tgen.gears["kb"]
    reset(kb)
    for dev in ("gw4", "gw6"):
        kb.cmd_raises("ip link set %s protodown on" % dev)
        assert link(kb, dev).get("proto_down") is True, dev
    check_states(tgen, "protodown", routed=True)
    sent = device_sends(tgen)
    assert sent == (0, 0), "a protodown device sent: %s" % (sent,)
    assert answers(tgen) == ("none", "none"), "a protodown device answered"
    reset(kb)


def test_svi_filter_drops(tgen):
    """A clsact on the SVI with one flower drop filter per MAC, both at one
    preference with two handles: kb routes nothing, the bridged copy and
    the advertisements pass, the devices still send and answer, kb's own
    traffic passes."""
    kb = tgen.gears["kb"]
    reset(kb)
    assert "clsact" not in qdiscs(kb)
    kb.cmd_raises("tc qdisc add dev vlan100 clsact")
    add_filter(kb, V4)
    add_filter(kb, V6)
    want = {
        HANDLE[V4]: (PREF, "all", V4, 1),
        HANDLE[V6]: (PREF, "all", V6, 1),
    }
    assert filters(kb) == want
    check_states(tgen, "filter", routed=False)

    fdb_state(kb, "sticky")
    for fam in (4, 6):
        got = advert_to_svi(tgen, fam)
        assert got == "rx 1", "IPv%d advertisement on the SVI: %s" % (fam, got)
    fdb_state(kb, "none")
    sent = device_sends(tgen)
    assert sent == (1, 1), "the devices behind the filter sent: %s" % (sent,)
    assert answers(tgen) == (V4, V6), "the devices did not answer"
    assert ping_from_kb(kb) == {4: 0, 6: 0}, "kb's own traffic to h1 failed"


def test_svi_filter_per_handle(tgen):
    """Each handle closes only its MAC: one removed, the other stays, the
    removed one added again. A remove of what is not there is refused and
    changes nothing, and so are a second clsact and another protocol at
    the same preference. The qdisc stays when its last filter goes."""
    kb = tgen.gears["kb"]
    reset(kb)
    kb.cmd_raises("tc qdisc add dev vlan100 clsact")
    add_filter(kb, V4)
    add_filter(kb, V6)

    assert del_filter(kb, V4) == 0
    assert list(filters(kb)) == [HANDLE[V6]]
    check_states(tgen, "filter v6 only", routed=None, mac_routed={V4: 1, V6: 0})

    assert del_filter(kb, V4) != 0, "a filter that is not there was removed"
    assert list(filters(kb)) == [HANDLE[V6]]

    add_filter(kb, V4)
    assert sorted(filters(kb)) == sorted(HANDLE.values())
    check_states(tgen, "filter added again", routed=False)

    rc, _, _ = kb.net.cmd_status("tc qdisc add dev vlan100 clsact", warn=False)
    assert rc != 0, "a second clsact was accepted"
    rc, _, _ = kb.net.cmd_status(
        "tc filter add dev vlan100 ingress pref %d handle 0x5f000001 protocol ip"
        " flower dst_mac 02:00:00:00:99:99 action drop" % PREF,
        warn=False,
    )
    assert rc != 0, "another protocol at the preference was accepted"
    assert sorted(filters(kb)) == sorted(HANDLE.values())

    assert del_filter(kb, V4) == 0
    assert del_filter(kb, V6) == 0
    assert filters(kb) == {}
    assert del_filter(kb, V6) != 0, "a filter of an empty preference was removed"
    assert "clsact" in qdiscs(kb), "the clsact went with its last filter"
    check_states(tgen, "clsact without filters", routed=True)
    reset(kb)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
