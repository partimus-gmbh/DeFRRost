# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Hosts below the switch of bgp_evpn_mh_mode, and who knows of them.

A host is a VLAN and a MAC. It talks at h1, so its frames reach the ports of
both leaves (talking()), or into the port of one leaf alone (says()). What is
known of it: the row in the bridge of a leaf, the host in its zebra, and the
routes that leaf3 has of it.
"""

import json
import os
import shlex
import signal
from contextlib import contextmanager

from lib import evpn_wire as wire

from downstream import ES_PORT, TRUNK, run
from mode_lab import ASN, ESI, L3VNI, LO, MAX_ET, PEER, log_lines, route

CWD = os.path.dirname(os.path.realpath(__file__))
TALK = os.path.join(CWD, "talk.py")
NAME = {address: name for name, address in LO.items()}
NAME[PEER] = "peer"


# how the MACs of the hosts begin
OURS = "00:00:5e:02:"


def hosts(vlan, count=3, first=1):
    "Hosts of the VLAN, as (VLAN, MAC)."
    return [(vlan, OURS + "%02x:%02x" % (vlan, n)) for n in range(first, first + count)]


#
# what hosts do
#


def _words(some):
    return " ".join("%d/%s" % host for host in some)


def says(node, port, *some):
    """Each of some hosts sends one frame through the port of node. The bridge at
    the other end learns it, no other port hears it."""
    run(
        node, "python3 %s --dev %s --alone %s" % (shlex.quote(TALK), port, _words(some))
    )


def says_to(tgen, name, *some):
    "One frame of each host into the port of the leaf, the other leaf hears none."
    says(tgen.gears["sw"], TRUNK[name], *some)


@contextmanager
def talking(tgen, *some, every=50, to=None):
    """The hosts at h1 talk to everybody all the time. With to their frames go
    into the port of that leaf alone."""
    node, port = ("sw", TRUNK[to] + " --alone") if to else ("h1", "h1-eth0")
    proc = tgen.gears[node].popen(
        "exec python3 %s --dev %s --every %d %s"
        % (shlex.quote(TALK), port, every, _words(some))
    )
    try:
        yield
        assert proc.poll() is None, "the hosts stopped talking"
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=30)


def put_row(leaf, host, port=ES_PORT, kind="dynamic"):
    "A row in the bridge of the leaf as if the port had learned the host."
    run(
        leaf,
        "bridge fdb replace %s dev %s vlan %d master %s"
        % (host[1], port, host[0], kind),
    )


#
# what is known of them
#


def rows(leaf, port=ES_PORT, vlan=None):
    """{(VLAN, MAC): "static" or "dynamic"} of the bridge at the port, its own
    addresses left out."""
    out = leaf.cmd_raises("bridge -j fdb show br br0 brport %s" % port)
    return {
        (row["vlan"], row["mac"]): "static"
        if row.get("state") == "static"
        else "dynamic"
        for row in json.loads(out or "[]")
        if "vlan" in row
        and row.get("master")
        and row.get("state") != "permanent"
        and vlan in (None, row["vlan"])
    }


def host_at(leaf, host):
    "What zebra of the leaf has of the host, {} for nothing."
    out = leaf.vtysh_cmd("show evpn mac vni %d mac %s json" % host, isjson=True)
    return (out or {}).get(host[1], {})


def _paths(tree):
    "Each path of a MAC/IP route in the output of bgpd."
    if isinstance(tree, dict) and "mac" in tree and "nexthops" in tree:
        yield tree
    elif isinstance(tree, (dict, list)):
        for branch in tree.values() if isinstance(tree, dict) else tree:
            yield from _paths(branch)


def routes_of(tgen, vlan):
    """{MAC: {(node, IP or None): sequence}}, the MAC/IP routes of the VNI that
    leaf3 has. The node is that of the next hop."""
    leaf3 = tgen.gears["leaf3"]
    out = leaf3.vtysh_cmd("show bgp l2vpn evpn route type macip json", isjson=True)
    found = {}
    for path in _paths(out):
        words = path.get("extendedCommunity", {}).get("string", "").split()
        if "RT:%d:%d" % (ASN, vlan) not in words:
            continue
        key = (NAME.get(path["nexthops"][0]["ip"]), path.get("ip"))
        number = [
            int(word[3:].split(",")[0]) for word in words if word.startswith("MM:")
        ]
        found.setdefault(path["mac"], {})[key] = number[0] if number else 0
    return found


def macip_words(leaf, host):
    "The lines of bgpd's log about words of zebra for the host."
    return log_lines(leaf, "Recv MACIP", host[1])


#
# checks: None, or what is wrong
#


def reported_by(tgen, some, *names):
    "leaf3 has a route of each host from names and from nobody else."

    def check():
        have = {}
        for vlan in {vlan for vlan, _ in some}:
            have[vlan] = routes_of(tgen, vlan)
        wrong = {}
        for vlan, mac in some:
            nodes = {node for node, _ in have[vlan].get(mac, {})}
            if nodes != set(names):
                wrong["%d/%s" % (vlan, mac)] = sorted(nodes)
        return "reported by %s and not by %s" % (wrong, names) if wrong else None

    return check


def not_reported_by(tgen, name, some):
    "leaf3 has no route of any of the hosts from name."

    def check():
        left = [
            "%d/%s" % (vlan, mac)
            for vlan, mac in some
            if name in {node for node, _ in routes_of(tgen, vlan).get(mac, {})}
        ]
        return "%s still reports %s" % (name, left) if left else None

    return check


def no_rows(leaf, some, port=ES_PORT):
    "The bridge has no row of the hosts at the port."

    def check():
        left = [host for host in rows(leaf, port) if host in some]
        return "%s has rows at %s: %s" % (leaf.name, port, left) if left else None

    return check


def has_rows(leaf, some, port=ES_PORT):
    def check():
        have = rows(leaf, port)
        gone = [host for host in some if host not in have]
        return "%s has no rows at %s: %s" % (leaf.name, port, gone) if gone else None

    return check


def zebra_has(leaf, some, *kinds, port=None):
    """zebra has each host as one of kinds: "local", "remote", None for not at
    all. A MAC that is there for its neighbors only counts as None."""

    def check():
        wrong = {}
        for host in some:
            entry = host_at(leaf, host)
            kind = entry.get("type")
            kind = kind if kind in ("local", "remote") else None
            if kind not in kinds or (port and entry.get("intf") != port):
                wrong["%d/%s" % host] = (kind, entry.get("intf"))
        return "zebra of %s has %s" % (leaf.name, wrong) if wrong else None

    return check


def all_of(*checks):
    "Each of the checks."

    def check():
        wrong = [w for w in (each() for each in checks) if w]
        return "; ".join(wrong) or None

    return check


def shown(leaf, vlan):
    """What zebra says of the hosts of the VLAN at the segment: "taken", "closing",
    "ending" or "gone"."""
    out = leaf.vtysh_cmd("show evpn es-evi vni %d json" % vlan, isjson=True)
    for evi in out or []:
        if evi["esi"] == ESI:
            return evi.get("hosts", {}).get("state")
    return None


#
# the routes of the scripted peer
#


def other_segment(esi, vnis):
    "The peer has the all-active segment esi for itself: A-D per ES, A-D per EVI."
    esi = wire.esi_bytes(esi)
    whole = wire.type1_nlri(PEER + ":6", esi, MAX_ET, 0)
    return [route(whole, vnis, wire.esi_label_ec(single_active=False))] + [
        route(wire.type1_nlri("%s:%d" % (PEER, vni), esi, 0, vni), (vni,))
        for vni in vnis
    ]


def peer_route(host, sequence, ip=None, esi=ESI):
    "The peer reports the host behind the segment esi, None for no segment."
    vlan, mac = host
    esi = {"esi": wire.esi_bytes(esi)} if esi else {}
    if ip:
        esi["label2"] = L3VNI
    nlri = wire.type2_nlri("%s:%d" % (PEER, vlan), mac, ip, vlan, **esi)
    more = [wire.mm_ec(sequence)]
    if ip:
        more.append(wire.router_mac_ec("02:aa:00:00:00:09"))
    return route(nlri, (vlan, L3VNI) if ip else (vlan,), *more)
