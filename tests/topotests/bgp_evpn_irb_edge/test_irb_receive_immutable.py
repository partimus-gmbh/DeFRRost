#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The immutable flag (I) of the ARP/ND extended community on received
MAC/IP routes, and evpn/arp-nd-community/receive-immutable-flag.

Layout and injector as in irb_receive_common.py: ExaBGP 6 at 10.20.1.9 in
the spine's namespace, an iBGP neighbor of leaf2 only, sends hand-built
routes. h2 sits behind leaf2 in VLAN 200 (bridge domain 200, mode 1, with
unsolicited neighbor learning).

What RFC 9047 3.2 and RFC 9161 3.7 ask for, and what honor (unset at every
level) does:
- An IP binding received with I 1 is an immutable binding: a host of this
  node does not take the address with another MAC. The kernel already
  keeps the NOARP entry zebra installs against every ARP and NA a host
  sends, a learn that still reaches zebra (here an entry the test writes
  into the kernel) is refused and the kernel gets the binding back
  (receive-state local-remote-immutable). The route zebra keeps owns the
  address, also after a learn on the peer's own MAC turned zebra's
  neighbor local. A learn on an IRB MAC of this node counts as
  local-irb-mac and gives the kernel the binding back the same way.
- Not done, a documented limit: RFC 9161 3.7 would also have the binding
  take the address from a host of this node that has it with another MAC
  and a higher MAC Mobility sequence. BGP selects per address by sequence
  and does not read I, so the host keeps it.
- It never counts as an address move for duplicate address detection
  (RFC 9161 3.7 a).
- Two peer bindings with I 1 for one address and different MACs (RFC
  9047 3.2 asks for the latest and an alert): BGP selects one per
  address, by sequence first. When its selection moves the address from
  one to the other, zebra logs a warning, at most one a minute per
  bridge domain. A second binding that loses the selection never reaches
  zebra and draws no warning, a documented limit.
ignore reads I 1 as I 0, as upstream FRR does.

bgpd hands zebra the VTEP of the peer whose route it is with every MAC/IP
route, for these reports. Its record on the ZAPI is checked here too.
"""

import json
import os
import re
import sys
import time

import pytest
from scapy.all import ARP, Ether, ICMPv6ND_NA, IPv6, rdpcap

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.scapy_capture import start_capture, stop_capture

from irb_edge_common import (
    VMAC4,
    any_mac,
    check_oper_setting,
    check_type2,
    effective,
    eui64_ll,
    expect,
    holds,
    host_mac,
    ping,
    set_levels,
    set_setting,
    unique_mac,
    vip,
    zebra_mac,
    zebra_neigh,
    set_dad,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    ESI,
    FRAME,
    INJ_IP,
    INJ_RD,
    _tgen,
    check_dad_policy,
    check_injected,
    check_mac_local,
    check_neigh,
    check_refused,
    check_remote_mac,
    ensure_es,
    inject,
    leaf_python,
    receive_state,
    reload_injector,
    route,
    short_sync_hold,
    stop_injector,
)

O = 0x02
I = 0x08

SETTING = "arp-nd-community/receive-immutable-flag"

# the MAC of the peers' bindings, the MAC a host claims an address with, a
# second peer binding's MAC
MAC1 = "02:aa:00:00:07:01"
MAC2 = "02:aa:00:00:07:02"
MAC3 = "02:aa:00:00:07:03"


def imm_route(mac, ip, vni=200, flags=None, seq=0):
    """A peer's dynamic MAC/IP route with one ARP/ND community of flags (I,
    and O on IPv6, when None), no community when flags is []."""
    r = route(mac, ip, vni=vni, static=False, seq=seq)
    if flags is None:
        flags = [O | I] if ":" in ip else [I]
    r["arp_nd"] = flags
    return r


def kernel_entry(leaf, dev, ip):
    fam = "-6" if ":" in ip else "-4"
    out = leaf.cmd_raises("ip -j %s neigh show dev %s" % (fam, dev))
    have = [n for n in json.loads(out or "[]") if n.get("dst") == ip]
    return have[0] if have else None


def check_binding(leaf, vni, ip, mac):
    """zebra has the peer's binding of ip to mac as remote neighbor and the
    kernel has it as zebra installs it (NOARP)."""
    res = check_neigh(leaf, vni, ip, "remote", mac)
    if res:
        return res
    k = kernel_entry(leaf, "vlan%d" % vni, ip)
    if not k or k.get("lladdr") != mac or "NOARP" not in k.get("state", []):
        return "%s vlan%d %s: kernel %s, expected %s NOARP" % (
            leaf.name,
            vni,
            ip,
            k,
            mac,
        )
    return None


def kernel_learns(leaf, vni, ip, mac):
    """The kernel learns ip on mac on the SVI, as from a host's ARP or NA
    the kernel accepted: zebra gets a local neighbor for it."""
    leaf.cmd_raises(
        "ip neigh replace %s lladdr %s dev vlan%d nud stale" % (ip, mac, vni)
    )


def refusals(leaf, vni):
    return receive_state(leaf, vni).get("local-remote-immutable", 0)


def check_claim_refused(leaf, vni, ip, mac, minimum):
    """The claim of ip with mac counted as local-remote-immutable, the
    last refusal."""
    return check_refused(
        leaf,
        vni,
        "local-remote-immutable",
        minimum=minimum,
        last={"reason": "local-remote-immutable", "mac": mac, "address": ip},
    )


def received(leaf, ip):
    "The MACs of the MAC/IP routes for ip zebra received from bgpd, in order."
    log = leaf.run("cat %s/zebra.log" % leaf.gearlogdir)
    macs = []
    for line in log.splitlines():
        m = re.search(r"Recv MACIP ADD VNI \d+ MAC (\S+) IP (\S+) ", line)
        if m and m.group(2) == ip:
            macs.append(m.group(1))
    return macs


def zebra_log(leaf):
    return leaf.run("cat %s/zebra.log" % leaf.gearlogdir).splitlines()


def forget(leaf, vni, *ips):
    for ip in ips:
        leaf.run("ip neigh del %s dev vlan%d" % (ip, vni))


#
# what the kernel does with a host's ARP and NA
#

# a host's ARP and NA for an address, scapy on h2:
# send.py <host MAC> <SVI MAC> <IPv4> <IPv6> <SVI IPv4> <SVI link-local> kind
SEND = """
import sys
from scapy.all import ARP, Ether, ICMPv6ND_NA, ICMPv6NDOptDstLLAddr, IPv6, conf, sendp
conf.verb = 0
hmac, svimac, x4, x6, vip, svill, kind = sys.argv[1:8]
bc = "ff:ff:ff:ff:ff:ff"
if kind == "garp-request":
    p = Ether(src=hmac, dst=bc) / ARP(op=1, hwsrc=hmac, psrc=x4, pdst=x4)
elif kind == "garp-reply":
    p = Ether(src=hmac, dst=bc) / ARP(op=2, hwsrc=hmac, psrc=x4, pdst=x4, hwdst=bc)
elif kind == "arp-reply":
    p = Ether(src=hmac, dst=svimac) / ARP(
        op=2, hwsrc=hmac, psrc=x4, pdst=vip, hwdst=svimac
    )
elif kind == "arp-request":
    p = Ether(src=hmac, dst=bc) / ARP(op=1, hwsrc=hmac, psrc=x4, pdst=vip)
elif kind == "na-unsolicited":
    p = (
        Ether(src=hmac, dst="33:33:00:00:00:01")
        / IPv6(src=x6, dst="ff02::1", hlim=255)
        / ICMPv6ND_NA(tgt=x6, R=0, S=0, O=1)
        / ICMPv6NDOptDstLLAddr(lladdr=hmac)
    )
else:
    assert kind == "na-unicast", kind
    p = (
        Ether(src=hmac, dst=svimac)
        / IPv6(src=x6, dst=svill, hlim=255)
        / ICMPv6ND_NA(tgt=x6, R=0, S=1, O=1)
        / ICMPv6NDOptDstLLAddr(lladdr=hmac)
    )
sendp(p, iface="h2-eth0")
"""

HOST_V4 = ("garp-request", "garp-reply", "arp-reply", "arp-request")
HOST_V6 = ("na-unsolicited", "na-unicast")


def host_sends(tgen, kind, x4, x6):
    h2 = tgen.gears["h2"]
    script = os.path.join(tgen.logdir, "send_arp_nd.py")
    if not os.path.exists(script):
        with open(script, "w") as f:
            f.write(SEND)
    svi = any_mac(200)
    h2.cmd_raises(
        "python3 %s %s %s %s %s %s %s %s"
        % (script, host_mac(h2), svi, x4, x6, vip(200), eui64_ll(svi), kind)
    )


def neigh_events(leaf, ips):
    """zebra's log lines of a kernel neighbor update for one of ips, a
    local learn, the end of an entry or the kernel's echo of zebra's own."""
    log = leaf.run("cat %s/zebra.log" % leaf.gearlogdir)
    out = []
    for line in log.splitlines():
        m = re.search(r"neighbor (\S+) on \S+, L2-VNI \d+: MAC", line)
        if m and m.group(1) in ips:
            out.append(line)
    return out


def claims(path, hmac, x4, x6, vip4):
    """The kinds of host_sends() among the packets of the capture at path:
    those from hmac that claim x4 or x6."""
    seen = set()
    for p in rdpcap(path):
        if not p.haslayer(Ether) or p[Ether].src != hmac:
            continue
        if p.haslayer(ARP) and p[ARP].psrc == x4:
            a = p[ARP]
            if a.pdst == x4:
                seen.add("garp-request" if a.op == 1 else "garp-reply")
            elif a.pdst == vip4:
                seen.add("arp-request" if a.op == 1 else "arp-reply")
        elif p.haslayer(ICMPv6ND_NA) and p[ICMPv6ND_NA].tgt == x6:
            seen.add("na-unsolicited" if p[IPv6].dst == "ff02::1" else "na-unicast")
    return seen


def test_host_messages_keep_immutable_binding():
    """A peer binds an IPv4 and an IPv6 address with I 1 to MAC1. h2 claims
    both with its own MAC: gratuitous ARP request and reply, an ARP reply
    and an ARP request to the SVI, an unsolicited and a unicast neighbor
    advertisement. All six reach the SVI (a capture on vlan200). The
    kernel keeps the NOARP entries zebra installed (kernels 6.18 and 7.0
    measured alike): zebra gets no neighbor update for either address and
    refuses nothing, so it did not repair a binding the kernel gave up.
    An ARP request from an address nobody binds, sent last, is learned:
    the messages before it arrived, and zebra's log shows that update.
    The same on any reading of I: it is the kernel's rule for NOARP
    entries. test_kernel_learn_of_immutable_binding_refused is the case
    where a learn reaches zebra and zebra repairs the binding."""
    tgen = _tgen()
    leaf2, h2 = tgen.gears["leaf2"], tgen.gears["h2"]
    x4, x6, free = "10.0.200.77", "2001:db8:200::77", "10.0.200.79"
    inject(tgen, [imm_route(MAC1, x4), imm_route(MAC1, x6)])
    for ip in (x4, x6):
        expect(check_binding, leaf2, 200, ip, MAC1)
    refused = refusals(leaf2, 200)
    events = len(neigh_events(leaf2, (x4, x6)))
    pcap = os.path.join(tgen.logdir, "host-claims.pcap")
    pid = start_capture(leaf2, "vlan200", pcap, "arp or icmp6")
    try:
        for kind in HOST_V4 + HOST_V6:
            host_sends(tgen, kind, x4, x6)
        host_sends(tgen, "arp-request", free, x6)
        expect(check_neigh, leaf2, 200, free, "local", host_mac(h2))
    finally:
        stop_capture(leaf2, pid, pcap)
    seen = claims(pcap, host_mac(h2), x4, x6, vip(200))
    assert seen == set(HOST_V4 + HOST_V6), "the SVI got only %s" % sorted(seen)
    assert neigh_events(leaf2, (free,)), "zebra logged no update of %s" % free
    late = neigh_events(leaf2, (x4, x6))[events:]
    assert not late, "zebra got neighbor updates: %s" % late
    assert refusals(leaf2, 200) == refused
    for ip in (x4, x6):
        assert check_binding(leaf2, 200, ip, MAC1) is None
    stop_injector()
    forget(leaf2, 200, free)


#
# (a) a host's claim of a peer's immutable binding
#


def test_kernel_learn_of_immutable_binding_refused():
    """A peer binds addresses to MAC1: an IPv4 and an IPv6 one with I 1, one
    with an ARP/ND community with I 0, one without any. The kernel learns
    each on MAC2. zebra refuses the learn of each I 1 binding, counts it
    as local-remote-immutable with MAC2 and the address as the last
    refusal, and gives the kernel the peer's binding back. The I 0 and the
    community-less bindings go to the host, as before."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    a4, a6 = "10.0.200.81", "2001:db8:200::81"
    i0, none = "10.0.200.82", "10.0.200.83"
    inject(
        tgen,
        [
            imm_route(MAC1, a4),
            imm_route(MAC1, a6),
            imm_route(MAC1, i0, flags=[0]),
            imm_route(MAC1, none, flags=[]),
        ],
    )
    for ip in (a4, a6, i0, none):
        expect(check_binding, leaf2, 200, ip, MAC1)
    for ip in (a4, a6):
        before = refusals(leaf2, 200)
        kernel_learns(leaf2, 200, ip, MAC2)
        expect(check_binding, leaf2, 200, ip, MAC1)
        expect(check_claim_refused, leaf2, 200, ip, MAC2, before + 1)
    for ip in (i0, none):
        kernel_learns(leaf2, 200, ip, MAC2)
        expect(check_neigh, leaf2, 200, ip, "local", MAC2)
    stop_injector()
    forget(leaf2, 200, i0, none)


def sessions(leaf2):
    "How often leaf2's session to the injector came up."
    out = leaf2.vtysh_cmd("show bgp neighbors %s json" % INJ_IP, isjson=True)
    return out.get(INJ_IP, {}).get("connectionsEstablished")


def check_peer_route_only(leaf2, ip):
    """BGP on leaf2 has the injector's route of ip with MAC1 and no route
    of its own for ip: the peer's route is the selected one."""
    res = check_type2(
        leaf2, leaf2, 200, present=[(MAC1, ip)], static=False, rd=INJ_RD % 200
    )
    if res:
        return res
    return check_type2(leaf2, leaf2, 200, absent=[(MAC1, ip), (MAC2, ip)])


def same_mac_learn(leaf2, ip):
    """The kernel learns ip on the peer's MAC1, which moves nothing: zebra
    has a local neighbor and BGP keeps the peer's route selected."""
    kernel_learns(leaf2, 200, ip, MAC1)
    expect(check_neigh, leaf2, 200, ip, "local", MAC1)
    expect(check_peer_route_only, leaf2, ip)


def other_mac_learn(leaf2, ip, honor):
    """The kernel learns ip on MAC2 after the same-MAC learn. honor: zebra
    refuses it and the kernel ends with the peer's MAC1. ignore: the host
    takes the address."""
    before = refusals(leaf2, 200)
    kernel_learns(leaf2, 200, ip, MAC2)
    if honor:
        expect(check_binding, leaf2, 200, ip, MAC1)
        expect(check_claim_refused, leaf2, 200, ip, MAC2, before + 1)
        expect(check_peer_route_only, leaf2, ip)
    else:
        expect(check_neigh, leaf2, 200, ip, "local", MAC2)
        assert refusals(leaf2, 200) == before


def check_local_kept(leaf2, ip):
    """zebra keeps the local neighbor of ip on MAC1 the same-MAC learn left,
    and the kernel the entry it learned (not zebra's NOARP one)."""
    res = check_neigh(leaf2, 200, ip, "local", MAC1)
    if res:
        return res
    k = kernel_entry(leaf2, "vlan200", ip)
    if not k or k.get("lladdr") != MAC1 or "NOARP" in k.get("state", []):
        return "%s vlan200 %s: kernel %s, expected the learned MAC1 entry" % (
            leaf2.name,
            ip,
            k,
        )
    return None


def test_same_mac_learn_keeps_immutable_binding():
    """A learn of a peer's I 1 binding on the peer's own MAC moves nothing,
    so zebra takes it as a local neighbor while BGP keeps the peer's
    route. The binding still belongs to the peer's route: a later learn
    of the address on MAC2 is refused (counted, the kernel gets MAC1 back
    from the route zebra keeps). A change to ignore (bridge domain 200)
    after the same-MAC learn leaves zebra's local neighbor and the
    kernel's entry as they are, and MAC2 is then the host's."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    h4, h6 = "10.0.200.96", "2001:db8:200::96"
    j4, j6 = "10.0.200.97", "2001:db8:200::97"
    inject(tgen, [imm_route(MAC1, ip) for ip in (h4, h6, j4, j6)])
    try:
        for ip in (h4, h6, j4, j6):
            expect(check_binding, leaf2, 200, ip, MAC1)
        up = sessions(leaf2)
        for ip in (h4, h6):
            same_mac_learn(leaf2, ip)
            other_mac_learn(leaf2, ip, True)
        for ip in (j4, j6):
            same_mac_learn(leaf2, ip)
        set_setting(leaf2, SETTING, "ignore", "bridge-domain", 200)
        expect(
            check_oper_setting,
            leaf2,
            200,
            "arp-nd-community",
            "oper-receive-immutable-flag",
            "ignore",
            "receive-immutable-flag-origin",
            "bridge-domain",
        )
        # neither the host nor BGP changed the binding
        for ip in (j4, j6):
            holds(check_local_kept, leaf2, ip, seconds=3)
        for ip in (j4, j6):
            other_mac_learn(leaf2, ip, False)
        assert sessions(leaf2) == up, "the injector's session went down"
    finally:
        set_setting(leaf2, SETTING, None, "bridge-domain", 200)
        stop_injector()
        forget(leaf2, 200, h4, h6, j4, j6)


def test_irb_mac_learn_keeps_immutable_binding():
    """The same-MAC learn of a peer's I 1 binding, then a learn of the
    address on leaf2's own anycast MAC of bridge domain 200: zebra refuses
    it as local-irb-mac (the MAC of an IRB device is no host's) and gives
    the kernel the peer's binding back from the route it keeps, as it does
    for MAC2: in place, the kernel never drops the entry and zebra
    withdraws nothing from bgpd. BGP keeps the peer's route selected."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    h4, h6 = "10.0.200.98", "2001:db8:200::98"
    irb = any_mac(200)
    inject(tgen, [imm_route(MAC1, ip) for ip in (h4, h6)])
    try:
        for ip in (h4, h6):
            expect(check_binding, leaf2, 200, ip, MAC1)
        for ip in (h4, h6):
            same_mac_learn(leaf2, ip)
        since = len(zebra_log(leaf2))
        for ip in (h4, h6):
            before = receive_state(leaf2, 200).get("local-irb-mac", 0)
            kernel_learns(leaf2, 200, ip, irb)
            expect(
                check_refused,
                leaf2,
                200,
                "local-irb-mac",
                minimum=before + 1,
                last={"reason": "local-irb-mac", "mac": irb, "address": ip},
            )
            expect(check_binding, leaf2, 200, ip, MAC1)
            expect(check_peer_route_only, leaf2, ip)
        # the kernel's notifications of the repair change nothing
        for ip in (h4, h6):
            holds(check_binding, leaf2, 200, ip, MAC1, seconds=3)
        # zebra installed the route it keeps in place: the kernel never
        # dropped the entry and zebra withdrew nothing from bgpd, whose
        # route sent again would repair the binding only after a gap
        gone = [
            line
            for line in zebra_log(leaf2)[since:]
            for ip in (h4, h6)
            if re.search(
                r"neighbor {0} on .* gone|neighbor row of {0} on \d+: (?!remote)"
                r"|Send MACIP Del .* IP {0} ".format(re.escape(ip)),
                line,
            )
        ]
        assert not gone, "leaf2 dropped the binding on the way: %s" % gone
    finally:
        stop_injector()
        forget(leaf2, 200, h4, h6)


def check_host_keeps(leaf2, hmac, ips):
    """leaf2 keeps h2's bindings of ips and zebra got no peer route for
    them."""
    for ip in ips:
        res = check_neigh(leaf2, 200, ip, "local", hmac)
        if res:
            return res
        if received(leaf2, ip):
            return "leaf2: zebra received routes for %s: %s" % (ip, received(leaf2, ip))
    return None


def test_host_with_higher_sequence_keeps_address():
    """The limit of honor, documented: h2 moved to leaf2 from a peer, so
    its MAC and its addresses have a sequence above 0 on leaf2, and leaf2
    advertises h2's bindings of two addresses. A peer's routes with
    sequence 0 bind them to MAC1, the first with I 1, the second with I
    0. BGP selects per address by sequence and does not read I: h2's
    bindings win both, zebra never gets the peer's routes, and leaf2
    keeps advertising h2's bindings. RFC 9161 3.7 would have the binding
    with I 1 win."""
    tgen = _tgen()
    leaf2, h2 = tgen.gears["leaf2"], tgen.gears["h2"]
    hmac = host_mac(h2)
    d4, e4 = "10.0.200.84", "10.0.200.85"
    # one more than leaf2's own, so the peer's route wins and h2 moves
    seq = (zebra_mac(leaf2, 200, hmac) or {}).get("localSequence", 0) + 1
    inject(tgen, [route(hmac, vni=200, static=False, seq=seq)])
    expect(check_remote_mac, leaf2, 200, hmac, True)
    expect(ping, h2, vip(200))
    expect(check_mac_local, leaf2, 200, hmac, irb=False)
    for ip in (d4, e4):
        h2.cmd_raises("ip addr add %s/24 dev h2-eth0" % ip)
        h2.run("ping -c 1 -W 1 -I %s %s" % (ip, vip(200)))
        expect(check_neigh, leaf2, 200, ip, "local", hmac)
        assert zebra_neigh(leaf2, 200, ip).get("localSequence", 0) >= 1
    expect(
        check_type2,
        tgen.gears["spine"],
        leaf2,
        200,
        present=[(hmac, d4), (hmac, e4)],
        static=False,
        only_macs=[hmac],
    )

    reload_injector(tgen, [imm_route(MAC1, d4), imm_route(MAC1, e4, flags=[0])])
    expect(check_injected, leaf2, 2)
    holds(check_host_keeps, leaf2, hmac, (d4, e4), seconds=5)
    assert (
        check_type2(
            tgen.gears["spine"],
            leaf2,
            200,
            present=[(hmac, d4), (hmac, e4)],
            static=False,
            only_macs=[hmac],
        )
        is None
    )
    stop_injector()
    for ip in (d4, e4):
        h2.run("ip addr del %s/24 dev h2-eth0" % ip)
    h2.run("ip neigh flush all")
    forget(leaf2, 200, d4, e4)


#
# (c) duplicate address detection
#


def dad(leaf, on):
    "Duplicate address detection after two moves in 60 s, warn only."
    if on:
        set_dad(leaf, {"detect": "enable", "max-moves": 2, "detection-time": 60})
    else:
        set_dad(leaf, {"max-moves": None, "detection-time": None})
    expect(check_dad_policy, leaf, None)


def check_dad(leaf, vni, ip, mac, duplicate):
    """zebra has the peer's binding of ip to mac, a duplicate address
    exactly when duplicate."""
    n = zebra_neigh(leaf, vni, ip) or {}
    if (
        n.get("type") != "remote"
        or n.get("mac") != mac
        or bool(n.get("isDuplicate")) != duplicate
    ):
        return "%s vni %d %s: %s, expected the peer's %s, duplicate %s" % (
            leaf.name,
            vni,
            ip,
            n,
            mac,
            duplicate,
        )
    return None


def address_moves(tgen, ip, honor):
    """ip moves from a peer's binding without community (MAC1) to a host
    (MAC2, one move) and on to a peer's binding with I 1 (MAC3): a second
    move unless it does not count. Returns whether the address ended up a
    duplicate. The last binding has the higher sequence number of a real
    move: with an equal one the lower MAC, MAC1, holds the address until
    its route is withdrawn."""
    leaf2 = tgen.gears["leaf2"]
    reload_injector(tgen, [imm_route(MAC1, ip, flags=[])])
    expect(check_binding, leaf2, 200, ip, MAC1)
    kernel_learns(leaf2, 200, ip, MAC2)
    expect(check_neigh, leaf2, 200, ip, "local", MAC2)
    assert zebra_neigh(leaf2, 200, ip).get("detectionCount") == 1
    reload_injector(tgen, [imm_route(MAC3, ip, seq=1)])
    expect(check_dad, leaf2, 200, ip, MAC3, not honor)


def test_immutable_binding_out_of_duplicate_detection():
    """Duplicate address detection after two moves. An address the peers
    bind without community, then a host, then a peer with I 1: with honor
    the binding with I 1 is not a move and the address no duplicate, with
    ignore (bridge domain 200) it is the second move and the address a
    duplicate. Either way the binding with I 1 is installed."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    f4, g4 = "10.0.200.86", "10.0.200.87"
    dad(leaf2, True)
    inject(tgen, [imm_route(MAC1, f4, flags=[])])
    try:
        address_moves(tgen, f4, True)
        set_setting(leaf2, SETTING, "ignore", "bridge-domain", 200)
        expect(
            check_oper_setting,
            leaf2,
            200,
            "arp-nd-community",
            "oper-receive-immutable-flag",
            "ignore",
            "receive-immutable-flag-origin",
            "bridge-domain",
        )
        address_moves(tgen, g4, False)
    finally:
        set_setting(leaf2, SETTING, None, "bridge-domain", 200)
        stop_injector()
        dad(leaf2, False)
        for ip in (f4, g4):
            leaf2.vtysh_cmd("clear evpn dup-addr vni 200 ip %s" % ip)
        forget(leaf2, 200, f4, g4)


#
# (d) two peer bindings with I 1 for one address
#

CONFLICT = re.compile(r"bindings of (\S+) with the immutable flag")
# zebra's warnings of one bridge domain are at least this many seconds apart
CONFLICT_WARN_INTERVAL = 60


def conflict_warnings(leaf, ip=None):
    "zebra's warnings about two peer bindings with I 1, of ip if given."
    log = leaf.run("cat %s/zebra.log" % leaf.gearlogdir)
    lines = [l for l in log.splitlines() if CONFLICT.search(l)]
    if ip:
        lines = [l for l in lines if CONFLICT.search(l).group(1) == ip]
    return lines


def conflict(tgen, ip):
    """A peer binds ip to MAC1 with I 1, then also to MAC3 with I 1 and a
    higher sequence while it keeps the first: BGP selects MAC3 in place of
    MAC1 and zebra installs it."""
    leaf2 = tgen.gears["leaf2"]
    reload_injector(tgen, [imm_route(MAC1, ip)])
    expect(check_binding, leaf2, 200, ip, MAC1)
    reload_injector(tgen, [imm_route(MAC1, ip), imm_route(MAC3, ip, seq=1)])
    expect(check_binding, leaf2, 200, ip, MAC3)


def deliveries(leaf, ip):
    """(MAC, ARP/ND octet, sync) of each MAC/IP route for ip zebra received
    from bgpd, in order."""
    log = leaf.run("cat %s/zebra.log" % leaf.gearlogdir)
    out = []
    for line in log.splitlines():
        m = re.search(
            r"Recv (sync-)?MACIP ADD VNI \d+ MAC (\S+) IP (\S+) .*arp-nd (0x[0-9a-f]+) ",
            line,
        )
        if m and m.group(3) == ip:
            out.append((m.group(2), int(m.group(4), 16), bool(m.group(1))))
    return out


def check_conflict_warning(leaf, ip, old_vtep=INJ_IP, new_vtep=INJ_IP):
    """zebra warned once about ip, naming MAC3 from the peer new_vtep in
    place of MAC1 from the peer old_vtep."""
    lines = conflict_warnings(leaf, ip)
    if len(lines) != 1:
        return "%s: %d warnings about %s: %s" % (leaf.name, len(lines), ip, lines)
    want = "MAC %s from VTEP %s replaces MAC %s from VTEP %s" % (
        MAC3,
        new_vtep,
        MAC1,
        old_vtep,
    )
    if want not in lines[0]:
        return "%s: warning %s, expected %s" % (leaf.name, lines[0], want)
    return None


def log_time(line):
    "The time of a log line of an FRR daemon, seconds since the epoch."
    return time.mktime(time.strptime(" ".join(line.split()[:2]), "%Y/%m/%d %H:%M:%S"))


def test_conflicting_immutable_bindings():
    """A binding with I 1 that the peer replaces by withdrawing it before it
    advertises the new one (RFC 9047 3.2) is no conflict: no warning. A
    second binding with I 1 for the address and another MAC that loses
    BGP's selection by its lower sequence never reaches zebra: no warning
    either, a documented limit. One that wins it replaces the first, and
    zebra warns, naming both MACs. A second such address within the
    minute: installed the same way, no warning. A third after the minute:
    a warning that names the one left out. With ignore (bridge domain 200),
    before any warning, a conflict draws none."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    moved, lost, h4, j4, k4, l4 = (
        "10.0.200.90",
        "10.0.200.95",
        "10.0.200.91",
        "10.0.200.92",
        "10.0.200.93",
        "10.0.200.94",
    )
    inject(tgen, [imm_route(MAC1, moved)])
    expect(check_binding, leaf2, 200, moved, MAC1)
    stop_injector()
    inject(tgen, [imm_route(MAC3, moved)])
    expect(check_binding, leaf2, 200, moved, MAC3)

    reload_injector(tgen, [imm_route(MAC3, lost, seq=1)])
    expect(check_binding, leaf2, 200, lost, MAC3)
    reload_injector(tgen, [imm_route(MAC3, lost, seq=1), imm_route(MAC1, lost)])
    expect(check_injected, leaf2, 2)
    holds(check_binding, leaf2, 200, lost, MAC3, seconds=3)
    assert conflict_warnings(leaf2) == []

    # before any warning, so the minute between two does not hide one
    set_setting(leaf2, SETTING, "ignore", "bridge-domain", 200)
    try:
        conflict(tgen, l4)
        assert conflict_warnings(leaf2) == []
    finally:
        set_setting(leaf2, SETTING, None, "bridge-domain", 200)

    conflict(tgen, h4)
    expect(check_conflict_warning, leaf2, h4)
    first = conflict_warnings(leaf2)[-1]
    assert "not logged" not in first, first

    # only the new address's routes: a withdrawal is no conflict
    conflict(tgen, j4)
    left = log_time(first) + CONFLICT_WARN_INTERVAL + 1 - time.time()
    holds(
        lambda: None if not conflict_warnings(leaf2, j4) else "warned",
        seconds=max(left, 1),
    )

    conflict(tgen, k4)
    expect(check_conflict_warning, leaf2, k4)
    line = conflict_warnings(leaf2, k4)[-1]
    left_out = re.search(r"\((\d+) more like it not logged\)", line)
    assert left_out and int(left_out.group(1)) >= 1, line

    stop_injector()


# a second peer's VTEP, an address of no node on the injector's subnet
OTHER_VTEP = "10.20.1.10"


def test_conflict_after_sync_binding():
    """A peer binds an address with I 1 to MAC1 by a route on leaf2's ES 1.
    zebra gets the peer's route (sync) and, once leaf2 advertises the
    address as a proxy, leaf2's own path of it (the local sync path), both
    with I. A peer's I 1 route for the address with MAC3 and a higher
    sequence then wins BGP's selection: zebra gets it and warns of the
    conflict, naming each MAC with the VTEP of its peer: the sync route's
    ESI is its forwarding next hop, not the peer. The second binding comes
    from another VTEP, so a swapped attribution shows. The address is in
    bridge domain 100, so the conflicts of bridge domain 200 do not hold
    the warning back."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2 = tgen.gears["leaf2"]
    ip = "10.0.100.89"
    sync = dict(imm_route(MAC1, ip, vni=100), esi=ESI[1])
    other = dict(imm_route(MAC3, ip, vni=100, seq=1), nexthop=OTHER_VTEP)

    def synced():
        n = zebra_neigh(leaf2, 100, ip) or {}
        if n.get("type") != "local" or n.get("mac") != MAC1:
            return "leaf2 vni 100 %s: %s, expected a sync entry" % (ip, n)
        if len([d for d in deliveries(leaf2, ip) if d[0] == MAC1]) < 2:
            return "leaf2: zebra got %s for %s" % (deliveries(leaf2, ip), ip)
        return None

    inject(tgen, [sync])
    try:
        expect(synced)
        reload_injector(tgen, [sync, other])
        expect(check_neigh, leaf2, 100, ip, "remote", MAC3)
        got = deliveries(leaf2, ip)
        assert got[-1] == (MAC3, 0x01 | I, False), got
        expect(check_conflict_warning, leaf2, ip, INJ_IP, OTHER_VTEP)
        # every delivery of the peer's binding carried its I, the one of
        # the local sync path too
        assert all(nd & I for mac, nd, _ in got if mac == MAC1), got
    finally:
        stop_injector()


#
# the MAC/IP records bgpd hands zebra
#

# a MAC only this test's routes carry
MAC4 = "02:aa:00:00:07:04"
# a peer VTEP with an IPv6 address, and leaf2's own address on its subnet
PEER6 = "2001:db8:20:1::9"
LEAF2_PEER6 = "2001:db8:20:1::2/64"

TX_ADD = re.compile(r"Tx ADD MACIP, VNI (\d+) MAC (\S+) IP (\S+) .* peer VTEP (\S+)")
RX_ADD = re.compile(
    r"Recv (?:sync-)?MACIP ADD VNI (\d+) MAC (\S+)(?: IP (\S+))? flags .*"
    r" peer VTEP (\S+) from "
)


def bgpd_log(leaf):
    return leaf.run("cat %s/bgpd.log" % leaf.gearlogdir).splitlines()


def macip_adds(lines, regex, mac):
    """(VNI, address or None, peer VTEP) of each MAC/IP add of mac among
    the log lines, bgpd's sends (TX_ADD) or zebra's records (RX_ADD),
    sorted."""
    out = []
    for line in lines:
        m = regex.search(line)
        if m and m.group(2) == mac:
            ip = None if m.group(3) in (None, "(null)") else m.group(3)
            out.append((int(m.group(1)), ip, m.group(4)))
    return sorted(out, key=str)


def check_records(leaf, bgpd_since, zebra_since, want):
    """bgpd handed zebra each add of want, and zebra read exactly bgpd's
    adds of MAC4: each once, with its address and its peer VTEP."""
    sent = macip_adds(bgpd_log(leaf)[bgpd_since:], TX_ADD, MAC4)
    read = macip_adds(zebra_log(leaf)[zebra_since:], RX_ADD, MAC4)
    missing = [w for w in want if w not in sent]
    if missing:
        return "%s: bgpd did not send %s: %s" % (leaf.name, missing, sent)
    if read != sent:
        return "%s: zebra read %s, bgpd sent %s" % (leaf.name, read, sent)
    return None


def test_macip_records_read_exactly():
    """bgpd hands zebra one MAC/IP record per message, and the record ends
    with the peer's VTEP, an IPv4 or an IPv6 address. Routes of one MAC
    from a peer with an IPv4 VTEP (bridge domain 200) and from one with an
    IPv6 VTEP (on leaf1's ES 2, so the forwarding VTEP before it is the
    IPv4 zero): MAC-only, with an IPv4 and with an IPv6 address. zebra
    reads each record once with the address and the peer VTEP bgpd sent,
    and reads nothing past the end of a message: no stream bounds warning
    and no record of a VNI leaf2 does not have."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2 = tgen.gears["leaf2"]
    a4, b4, b6 = "10.0.200.71", "10.0.100.71", "2001:db8:100::71"

    def v6_peer(r):
        return dict(r, esi=ESI[2], nexthop=PEER6)

    leaf2.cmd_raises("ip -6 addr add %s dev leaf2-eth0 nodad" % LEAF2_PEER6)
    bgpd_since, zebra_since = len(bgpd_log(leaf2)), len(zebra_log(leaf2))
    try:
        inject(
            tgen,
            [
                imm_route(MAC4, a4),
                v6_peer(route(MAC4, vni=100, static=False)),
                v6_peer(imm_route(MAC4, b4, vni=100)),
                v6_peer(imm_route(MAC4, b6, vni=100)),
            ],
        )
        want = [
            (200, a4, INJ_IP),
            (100, None, PEER6),
            (100, b4, PEER6),
            (100, b6, PEER6),
        ]
        expect(check_records, leaf2, bgpd_since, zebra_since, want)
        late = zebra_log(leaf2)[zebra_since:]
        bounds = [line for line in late if "out of bounds" in line]
        assert not bounds, "leaf2: zebra read past the end of %d messages: %s" % (
            len(bounds),
            bounds[0],
        )
        vnis = {int(m.group(1)) for m in map(RX_ADD.search, late) if m}
        assert vnis <= {100, 200}, "leaf2: zebra read records of the VNIs %s" % vnis
    finally:
        stop_injector()
        leaf2.run("ip -6 addr del %s dev leaf2-eth0" % LEAF2_PEER6)


# a host of leaf2 on its ES 1, and the MAC a peer binds the host's address to
MAC5 = "02:aa:00:00:07:05"
MAC6 = "02:aa:00:00:07:06"

RX_ADD_IP = re.compile(
    r"Recv (sync-)?MACIP ADD VNI \d+ MAC (\S+) IP (\S+) flags .*arp-nd (0x[0-9a-f]+) "
    r".* peer VTEP (\S+) from "
)


def adds_of(leaf, ip, mac):
    """(sync, ARP/ND octet, peer VTEP) of each MAC/IP route of mac for ip
    that zebra received from bgpd, in order."""
    out = []
    for line in zebra_log(leaf):
        m = RX_ADD_IP.search(line)
        if m and m.group(2) == mac and m.group(3) == ip:
            out.append((bool(m.group(1)), int(m.group(4), 16), m.group(5)))
    return out


def test_local_binding_and_sync_route_of_another_mac():
    """leaf2 has a host on its ES 1: MAC5 with an address. A peer's route on
    the ES binds the address to MAC6, with I 1: it is no sync route of
    leaf2's binding, so bgpd hands zebra nothing for MAC5 (leaf2's
    own path does not take the I and the peer-active state of the MAC6
    route, and does not go to zebra as an immutable sync binding of MAC5,
    with leaf2's own VTEP as the peer). Then a second peer binds the address to
    MAC5 on the ES, with I 0: zebra gets leaf2's path as a sync route with that
    peer's VTEP and without I, the flags and the VTEP of one route. The same
    route with I 1: the sync route carries I and the same VTEP."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2 = tgen.gears["leaf2"]
    short_sync_hold(leaf2)
    ip = "10.0.100.73"

    def host_on_es():
        m = zebra_mac(leaf2, 100, MAC5) or {}
        if m.get("type") != "local" or m.get("esi") != ESI[1]:
            return "leaf2 vni 100 %s: %s, expected local on ES 1" % (MAC5, m)
        return None

    def last_add(sync, immutable, vtep):
        got = adds_of(leaf2, ip, MAC5)[before:]
        want = (sync, immutable, vtep)
        if not got or (got[-1][0], bool(got[-1][1] & I), got[-1][2]) != want:
            return "leaf2: zebra got %s for %s %s, expected the last %s" % (
                got,
                MAC5,
                ip,
                want,
            )
        return None

    other = dict(imm_route(MAC6, ip, vni=100), esi=ESI[1], nexthop=OTHER_VTEP)
    # with an ES only a neighbor the kernel has as reachable is locally
    # active, and it must stay so for the test
    topotest.neigh_reachable_time(leaf2, ms=600000, devs=["vlan100"])
    try:
        leaf_python(leaf2, FRAME, MAC5, "esp")
        expect(host_on_es)
        leaf2.cmd_raises(
            "ip neigh replace %s lladdr %s dev vlan100 nud reachable" % (ip, MAC5)
        )
        expect(check_neigh, leaf2, 100, ip, "local", MAC5)
        expect(check_type2, leaf2, leaf2, 100, present=[(MAC5, ip)], static=False)
        before = len(adds_of(leaf2, ip, MAC5))

        inject(tgen, [other])
        holds(
            lambda: None
            if not adds_of(leaf2, ip, MAC5)[before:]
            else "leaf2: zebra got %s for %s %s from the route of %s"
            % (adds_of(leaf2, ip, MAC5)[before:], MAC5, ip, MAC6),
            seconds=5,
        )
        assert check_neigh(leaf2, 100, ip, "local", MAC5) is None

        own = dict(imm_route(MAC5, ip, vni=100, flags=[0]), esi=ESI[1])
        reload_injector(tgen, [other, own])
        expect(check_injected, leaf2, 2)
        expect(last_add, True, False, INJ_IP)
        reload_injector(tgen, [other, dict(own, arp_nd=[I])])
        expect(last_add, True, True, INJ_IP)
    finally:
        stop_injector()
        forget(leaf2, 100, ip)
        leaf2.run("bridge fdb del %s dev esbond master vlan 100" % MAC5)
        topotest.neigh_reachable_time(leaf2, devs=["vlan100"])


def log_has(leaf, since, pattern):
    "A line of leaf's zebra log after line since matches pattern."
    if any(re.search(pattern, line) for line in zebra_log(leaf)[since:]):
        return None
    return "%s: zebra logged no line matching %s" % (leaf.name, pattern)


def test_reports_name_the_peer_of_an_es_route():
    """Routes on leaf1's ES 2 have the ES as forwarding next hop, bgpd hands
    them to zebra with a zero VTEP. What zebra reports about them names
    the VTEP of the peer that sent them: the refusal of a route for
    leaf2's unique MAC on arrival (the counter's last record, the debug
    line and the warning), the debug line of a peer serving leaf2's
    anycast MAC (with an address of its own: leaf1's route of the MAC
    alone stays the selected one), and the refusal of a route zebra had
    installed when a device of leaf2 takes its MAC."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2 = tgen.gears["leaf2"]
    umac, dmac, aip = unique_mac("leaf2", 100), "02:aa:00:00:07:07", "10.0.100.74"
    since = len(zebra_log(leaf2))
    state = receive_state(leaf2, 100)
    unique, device = state.get("unique-mac", 0), state.get("device-mac", 0)
    peer_vtep = re.escape(INJ_IP)
    routes = [route(umac), route(VMAC4, aip), route(dmac)]
    inject(tgen, [dict(r, esi=ESI[2]) for r in routes])
    try:
        expect(
            check_refused,
            leaf2,
            100,
            "unique-mac",
            minimum=unique + 1,
            last={"reason": "unique-mac", "mac": umac, "vtep": INJ_IP},
        )
        expect(
            log_has, leaf2, since, r"refused .*: MAC %s .* VTEP %s$" % (umac, peer_vtep)
        )
        expect(
            log_has,
            leaf2,
            since,
            r"ignoring .* from VTEP %s: MAC %s" % (peer_vtep, umac),
        )
        expect(
            log_has,
            leaf2,
            since,
            r"VTEP %s serves anycast MAC %s IP %s " % (peer_vtep, VMAC4, aip),
        )

        expect(check_remote_mac, leaf2, 100, dmac, True)
        leaf2.cmd_raises("ip link add devv7 type dummy")
        leaf2.cmd_raises("ip link set devv7 address %s up" % dmac)
        expect(
            check_refused,
            leaf2,
            100,
            "device-mac",
            minimum=device + 1,
            last={"reason": "device-mac", "mac": dmac, "vtep": INJ_IP},
        )
        expect(
            log_has,
            leaf2,
            since,
            r"ignoring .* devv7 from VTEP %s: MAC %s" % (peer_vtep, dmac),
        )
    finally:
        stop_injector()
        leaf2.run("ip link del devv7")


#
# the setting at every level
#

# (global, domain, bridge domain) states of receive-immutable-flag, each
# value at each level, the value in use of bd100 and of bd200 (no bridge
# domain value) turning over between consecutive states
IMMUTABLE_STATES = [
    (None, None, None),
    ("ignore", None, None),
    ("ignore", "honor", None),
    ("honor", "ignore", None),
    ("honor", "ignore", "honor"),
    (None, "honor", "ignore"),
    ("ignore", None, "honor"),
    (None, None, "ignore"),
    ("honor", "honor", "honor"),
    ("ignore", "ignore", "ignore"),
    (None, None, None),
]

LEVEL_ADDR = {100: "10.0.100.88", 200: "10.0.200.88"}


def test_receive_immutable_levels():
    """receive-immutable-flag at the node, the domain and the bridge domain:
    the most specific level that sets it decides, unset is honor. In every
    state, for bd100 (its own value) and bd200 (domain and node only):
    oper-receive-immutable-flag and its origin say the value in use, and
    the kernel learns the address a peer binds with I 1 on MAC2. With
    honor zebra refuses it and the peer's binding stays, with ignore the
    host takes the address (MAC2 is no local MAC, so leaf2 does not
    advertise the host's binding and BGP keeps handing zebra the peer's
    route). A change to honor gives that address back to the peer's
    binding in place."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, [imm_route(MAC1, ip, vni=vni) for vni, ip in LEVEL_ADDR.items()])
    try:
        for glob, domain, bridge in IMMUTABLE_STATES:
            values = {"global": glob, "domain": domain, "bridge-domain": bridge}
            set_levels(leaf2, SETTING, values)
            v100 = effective(values, default="honor")
            v200 = effective(values, ("global", "domain"), default="honor")
            for vni, (value, origin) in ((100, v100), (200, v200)):
                expect(
                    check_oper_setting,
                    leaf2,
                    vni,
                    "arp-nd-community",
                    "oper-receive-immutable-flag",
                    value,
                    "receive-immutable-flag-origin",
                    origin,
                    count=15,
                )
                ip = LEVEL_ADDR[vni]
                if value == "honor":
                    expect(check_binding, leaf2, vni, ip, MAC1)
                    before = refusals(leaf2, vni)
                kernel_learns(leaf2, vni, ip, MAC2)
                if value == "honor":
                    expect(check_binding, leaf2, vni, ip, MAC1)
                    expect(check_claim_refused, leaf2, vni, ip, MAC2, before + 1)
                else:
                    expect(check_neigh, leaf2, vni, ip, "local", MAC2)
    finally:
        set_levels(
            leaf2, SETTING, {"global": None, "domain": None, "bridge-domain": None}
        )
        stop_injector()
        for vni, ip in LEVEL_ADDR.items():
            forget(leaf2, vni, ip)


def test_memory_leak():
    "Run the memory leak test and display results."
    tgen = _tgen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
