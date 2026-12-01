#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Helpers for the router advertisement tests of an IRB: the operational
leaves of irb/router-advertisement, captured router advertisements as
dicts, and what a host makes of them.
"""

import datetime
import json
import os
import signal

from scapy.all import rdpcap
from scapy.layers.inet import IP
from scapy.layers.inet6 import (
    ICMPv6ND_RA,
    ICMPv6ND_RS,
    ICMPv6NDOptDNSSL,
    ICMPv6NDOptMTU,
    ICMPv6NDOptPrefixInfo,
    ICMPv6NDOptRDNSS,
    ICMPv6NDOptRouteInfo,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)
from scapy.layers.l2 import Ether
from scapy.layers.vxlan import VXLAN

from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import get_topogen

from irb_edge_common import MODULE, VPLS, bd, expect

# scapy's value of the 2-bit preference of RFC 4191
PRF = {"medium": 0, "high": 1, "low": 3}
INFINITE = 0xFFFFFFFF


def ra_oper(leaf, vni):
    """The irb/router-advertisement container of bridge domain bd<vni> with
    its operational leaves, {} when the IRB has none."""
    out = json.loads(
        leaf.vtysh_cmd("show mgmt get-data %s with-config json" % VPLS.format(bd(vni)))
    )
    for l3vpn in out.get(MODULE, {}).get("l3vpn", []):
        for v in l3vpn.get("vpls", []):
            return v.get("irb", {}).get("router-advertisement", {})
    return {}


def check_ra_oper(leaf, vni, state, detail=None, **leaves):
    """send-state is state, send-detail contains detail, and every leaf
    given (dashes written as underscores) has its value, None: absent."""
    ra = ra_oper(leaf, vni)
    why = ra.get("send-detail")
    bad = ra.get("send-state") != state or (detail and detail not in (why or ""))
    for name, want in leaves.items():
        if ra.get(name.replace("_", "-")) != want:
            bad = True
    if bad:
        return "%s %s router-advertisement: %s, expected %s %s %s" % (
            leaf.name,
            bd(vni),
            {k: v for k, v in ra.items() if not isinstance(v, (dict, list))},
            state,
            detail or "",
            leaves,
        )
    return None


def ra_sent(leaf, vni):
    "The sent counter of the IRB's router advertisements."
    return ra_oper(leaf, vni).get("sent", 0)


def check_ra_sent(leaf, vni, at_least):
    got = ra_sent(leaf, vni)
    if got < at_least:
        return "%s %s sent %d router advertisements, waiting for %d" % (
            leaf.name,
            bd(vni),
            got,
            at_least,
        )
    return None


def ra_sent_to_all(leaf, vni):
    """The sent-to-all-nodes counter of the IRB's router advertisements:
    what the guide waits for before something is taken out."""
    return ra_oper(leaf, vni).get("sent-to-all-nodes", 0)


def check_ra_sent_to_all(leaf, vni, at_least):
    got = ra_sent_to_all(leaf, vni)
    if got < at_least:
        return "%s %s sent %d advertisements to all nodes, waiting for %d" % (
            leaf.name,
            bd(vni),
            got,
            at_least,
        )
    return None


def check_ra_quiet(leaf, vni, seconds):
    """The IRB's last advertisement is at least seconds old: with a long
    interval, the one a commit triggers has gone out by then."""
    last = ra_oper(leaf, vni).get("last-sent")
    now = int(leaf.cmd_raises("date +%s"))
    if not last:
        return None
    age = now - int(datetime.datetime.fromisoformat(last).timestamp())
    if age < seconds:
        return "%s %s sent an advertisement %d seconds ago" % (leaf.name, bd(vni), age)
    return None


def _decode(pkt):
    "A router advertisement or solicitation as a dict, None for anything else."
    when = float(pkt.time)
    outer = None
    if VXLAN in pkt:
        outer = pkt[IP].src
        pkt = pkt[VXLAN].payload
    if IPv6 not in pkt or (ICMPv6ND_RA not in pkt and ICMPv6ND_RS not in pkt):
        return None
    d = {
        "time": when,
        "outer": outer,
        "smac": pkt[Ether].src,
        "dmac": pkt[Ether].dst,
        "src": pkt[IPv6].src,
        "dst": pkt[IPv6].dst,
    }
    if ICMPv6ND_RS in pkt:
        d["type"] = "rs"
        return d

    ra = pkt[ICMPv6ND_RA]
    d.update(
        type="ra",
        hop=ra.chlim,
        M=ra.M,
        O=ra.O,
        prf=ra.prf,
        lifetime=ra.routerlifetime,
        reachable=ra.reachabletime,
        retrans=ra.retranstimer,
        slla=None,
        mtu=None,
        prefixes=[],
        routes=[],
        rdnss=[],
        dnssl=[],
    )
    opt = ra.payload
    while opt is not None and opt.name != "NoPayload":
        if isinstance(opt, ICMPv6NDOptSrcLLAddr):
            d["slla"] = opt.lladdr
        elif isinstance(opt, ICMPv6NDOptMTU):
            d["mtu"] = opt.mtu
        elif isinstance(opt, ICMPv6NDOptPrefixInfo):
            d["prefixes"].append(
                (
                    "%s/%d" % (opt.prefix, opt.prefixlen),
                    opt.L,
                    opt.A,
                    opt.validlifetime,
                    opt.preferredlifetime,
                )
            )
        elif isinstance(opt, ICMPv6NDOptRouteInfo):
            d["routes"].append(
                ("%s/%d" % (opt.prefix, opt.plen), opt.prf, opt.rtlifetime)
            )
        elif isinstance(opt, ICMPv6NDOptRDNSS):
            # (lifetime, server) in the order sent, over all RDNSS options
            d["rdnss"] += [(opt.lifetime, dns) for dns in opt.dns]
        elif isinstance(opt, ICMPv6NDOptDNSSL):
            names = [n.decode() if isinstance(n, bytes) else n for n in opt.searchlist]
            d["dnssl"] += [(opt.lifetime, n.rstrip(".")) for n in names]
        opt = opt.payload
    return d


class Capture:
    """Router advertisements and solicitations seen on an interface of a
    node, from now until stop(). On a leaf's underlay interface they are
    inside VXLAN, and 'outer' names the leaf that sent them."""

    count = 0

    def __init__(self, node, iface, underlay=False):
        Capture.count += 1
        self.node = node
        self.path = os.path.join(
            get_topogen().logdir, "ra-%s-%d.pcap" % (node.name, Capture.count)
        )
        bpf = "udp port 4789" if underlay else "icmp6"
        self.proc = start_capture(node, iface, self.path, bpf)

    def stop(self):
        "End the capture: its advertisements and its solicitations."
        stop_capture(self.node, self.proc, self.path)
        pkts = [_decode(p) for p in rdpcap(self.path)]
        pkts = [p for p in pkts if p]
        return (
            [p for p in pkts if p["type"] == "ra"],
            [p for p in pkts if p["type"] == "rs"],
        )


def withdrawn(ra):
    """What an advertisement tells hosts to drop: its options with
    lifetime 0, as {"prefixes": [(prefix, L, A)], "routes": [prefix],
    "rdnss": [server], "dnssl": [domain]} without the empty ones."""
    out = {
        "prefixes": [p[:3] for p in ra["prefixes"] if p[3] == 0],
        "routes": [r[0] for r in ra["routes"] if r[2] == 0],
        "rdnss": [d[1] for d in ra["rdnss"] if d[0] == 0],
        "dnssl": [d[1] for d in ra["dnssl"] if d[0] == 0],
    }
    return {k: v for k, v in out.items() if v}


def is_withdrawal(ra):
    """An advertisement that only tells hosts to drop things: every option
    it has carries lifetime 0 (the source link-layer address aside). zebra
    sends one right behind an advertisement of the configuration that had
    no room for all that is to be dropped."""
    lifetimes = (
        [p[3] for p in ra["prefixes"]]
        + [p[4] for p in ra["prefixes"]]
        + [r[2] for r in ra["routes"]]
        + [d[0] for d in ra["rdnss"]]
        + [d[0] for d in ra["dnssl"]]
    )
    return bool(lifetimes) and not any(lifetimes) and ra["mtu"] is None


def is_final(ra):
    """The advertisement of a router that leaves: router lifetime 0 and,
    unlike one of a router that is merely no default router, no source
    link-layer address."""
    return ra["lifetime"] == 0 and ra["slla"] is None


def check_paced(ras):
    """The advertisements to all nodes of one router, final ones aside,
    are at least 3 seconds apart (RFC 4861 6.2.6). One advertisement may
    be several packets (RFC 4861 6.2.3): packets that only tell hosts to
    drop things follow the one with the configuration at once. A router is
    a source address on a sending leaf."""
    last = {}
    for r in ras:
        if r["dst"] != "ff02::1" or is_final(r):
            continue
        key = (r["outer"], r["src"])
        if key in last:
            gap = r["time"] - last[key]["time"]
            if is_withdrawal(r) and gap < 0.5:
                continue
            if gap < 2.9:
                return "%s sent two advertisements %.3f s apart: %s then %s" % (
                    key,
                    gap,
                    last[key],
                    r,
                )
        last[key] = r
    return None


def check_no_repeats(ras):
    "No advertisement names a prefix, a route, a server or a domain twice."
    for r in ras:
        for kind, named in (
            ("prefixes", [p[0] for p in r["prefixes"] if p[1] or not p[2]]),
            ("prefixes", [p[0] for p in r["prefixes"] if p[2] or not p[1]]),
            ("routes", [x[0] for x in r["routes"]]),
            ("rdnss", [d[1] for d in r["rdnss"]]),
            ("dnssl", [d[1].lower() for d in r["dnssl"]]),
        ):
            if len(named) != len(set(named)):
                return "%s twice in one advertisement: %s" % (kind, r)
    return None


class RouteWatch:
    """What the host's routing table makes of addr, five times a second
    from now until stop(): the prefix of the route that matches. A route
    whose lifetime ran out no longer matches."""

    count = 0

    def __init__(self, host, addr):
        RouteWatch.count += 1
        self.host = host
        self.path = os.path.join(
            get_topogen().logdir, "route-watch-%d" % RouteWatch.count
        )
        pid = host.cmd_raises(
            "(while :; do ip -6 -j route get fibmatch %s; echo; sleep 0.2; done"
            " > %s 2>&1 & echo $!)" % (addr, self.path)
        ).strip()
        # the loop is a forked bash that never ends by itself
        self.proc = host.claim_process(pid, "bash")
        assert self.proc is not None, "route watch on %s did not start" % host.name

    def stop(self):
        "End the watch: the matching prefix of every look, in order."
        try:
            assert self.proc.signal(signal.SIGTERM), (
                "route watch on %s ended early" % self.host.name
            )
            self.proc.wait(5)
        finally:
            self.proc.close()
        seen = []
        for line in self.host.cmd_raises("cat %s" % self.path).splitlines():
            if line.strip():
                seen.append(json.loads(line)[0]["dst"])
        return seen


def content(ra):
    "What an advertisement carries, without when and how it travelled."
    return {k: v for k, v in ra.items() if k not in ("time", "outer", "dmac", "dst")}


def default_routers(host, dev):
    "The (gateway, protocol) of the host's IPv6 default routes, sorted."
    out = json.loads(
        host.cmd_raises("ip -6 -j route show default dev %s" % dev) or "[]"
    )
    hops = []
    for r in out:
        if "gateway" in r:
            hops.append((r["gateway"], r.get("protocol")))
        for nh in r.get("nexthops", []):
            hops.append((nh.get("gateway"), r.get("protocol")))
    return sorted(hops)


def check_default_routes(host, dev, routers):
    """The host's default routes go through exactly routers (link-locals),
    each learned from an advertisement. Unlike check_routers() this does
    not ask for the neighbor entry: the host's kernel drops the entry of a
    router that is silent and unused after a minute."""
    hops = default_routers(host, dev)
    if hops != sorted((ll, "ra") for ll in routers):
        return "%s default routers: %s, expected %s" % (host.name, hops, routers)
    return None


def check_routers(host, dev, routers):
    """The host's default routers are exactly routers, a dict of link-local
    to MAC, each learned from an advertisement and known as a router at
    that MAC."""
    hops = default_routers(host, dev)
    if hops != sorted((ll, "ra") for ll in routers):
        return "%s default routers: %s, expected %s" % (host.name, hops, routers)
    for ll, mac in routers.items():
        out = json.loads(
            host.cmd_raises("ip -6 -j neigh show %s dev %s" % (ll, dev)) or "[]"
        )
        if not out or out[0].get("lladdr") != mac or "router" not in out[0]:
            return "%s neighbor %s: %s, expected router at %s" % (
                host.name,
                ll,
                out,
                mac,
            )
    return None


def route_gateways(host, dev, prefix):
    "The gateways of the host's routes to prefix, learned from advertisements."
    out = json.loads(
        host.cmd_raises("ip -6 -j route show %s dev %s proto ra" % (prefix, dev))
        or "[]"
    )
    hops = set()
    for r in out:
        if "gateway" in r:
            hops.add(r["gateway"])
        for nh in r.get("nexthops", []):
            hops.add(nh.get("gateway"))
    return hops


def check_route(host, dev, prefix, gateways):
    "The host routes prefix through exactly these gateways (link-locals)."
    got = route_gateways(host, dev, prefix)
    if got != set(gateways):
        return "%s routes %s via %s, expected %s" % (
            host.name,
            prefix,
            sorted(got),
            sorted(gateways),
        )
    return None


def check_onlink(host, dev, prefix, present=True):
    "The host has (or lacks) the on-link route of prefix."
    out = json.loads(
        host.cmd_raises("ip -6 -j route show %s dev %s" % (prefix, dev)) or "[]"
    )
    onlink = [r for r in out if "gateway" not in r and "nexthops" not in r]
    if bool(onlink) != present:
        return "%s on-link routes of %s: %s, expected %s" % (
            host.name,
            prefix,
            out,
            "one" if present else "none",
        )
    return None


def slaac_addresses(host, dev, prefix):
    """The host's addresses in prefix (a /64) as (address, preferred
    lifetime, valid lifetime)."""
    net = prefix.split("::/")[0] + ":"
    out = json.loads(
        host.cmd_raises("ip -6 -j addr show dev %s scope global" % dev) or "[]"
    )
    return [
        (a["local"], a["preferred_life_time"], a["valid_life_time"])
        for i in out
        for a in i.get("addr_info", [])
        if a.get("local", "").startswith(net)
    ]


def check_slaac(host, dev, prefix, present=True):
    "The host has (or lacks) an autoconfigured address in prefix, a /64."
    net = prefix.split("::/")[0] + ":"
    out = json.loads(
        host.cmd_raises("ip -6 -j addr show dev %s scope global" % dev) or "[]"
    )
    addrs = [a.get("local", "") for i in out for a in i.get("addr_info", [])]
    found = any(a.startswith(net) for a in addrs)
    if found != present:
        return "%s addresses %s, %s expected in %s" % (
            host.name,
            addrs,
            "one" if present else "none",
            prefix,
        )
    return None


def link_local(host, dev):
    "The host's link-local address on dev."
    out = json.loads(host.cmd_raises("ip -6 -j addr show dev %s" % dev))
    for i in out:
        for a in i.get("addr_info", []):
            if a.get("scope") == "link" and "local" in a:
                return a["local"]
    assert False, "%s has no link-local on %s: %s" % (host.name, dev, out)
    return None


def solicit(host, dev, mac, src=None):
    """Send a router solicitation from the host: from its link-local with
    its MAC as source link-layer address, or from the unspecified address
    with src '::'."""
    if src is None:
        src = link_local(host, dev)
    slla = "" if src == "::" else "/ICMPv6NDOptSrcLLAddr(lladdr='%s')" % mac
    host.cmd_raises(
        'python3 -c "from scapy.all import *; conf.verb = 0; '
        "sendp(Ether(src='%s', dst='33:33:00:00:00:02')"
        "/IPv6(src='%s', dst='ff02::2', hlim=255)/ICMPv6ND_RS()%s, iface='%s')\""
        % (mac, src, slla, dev)
    )


def stop_zebra(leaf):
    "Stop zebra the orderly way (SIGTERM) and wait until it is gone."
    zebra = leaf.claim_pidfile("/var/run/frr/zebra.pid", "zebra")
    assert zebra is not None, "zebra does not run on %s" % leaf.name
    try:
        assert zebra.signal(signal.SIGTERM), "zebra on %s exited" % leaf.name

        def gone():
            return "zebra still runs" if zebra.running() else None

        expect(gone, count=60)
    finally:
        zebra.close()
