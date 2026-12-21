#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Helpers of the tenant tests: r1 runs bgpd
--model, its tenants are vrf entries with BGP. bgpd's
state is read from `show bgp state-text` (one block per instance, from its
`router bgp AS [vrf NAME]` line to its `exit`) and `show bgp vrfs json`,
the kernel's from `ip -j link`, zebra's from mgmtd's operational data.
"""

import copy
import json
import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.bgp_restart_peers import sessions_before, wait_sessions_back
from lib.mgmt_edit import (
    VRF_LIST,
    config_loads_ok,
    datastore,
    edit_ok,
    native_edit_ok,
    typed_on,
    vrf_entries,
    vrf_list_edits,
    vrf_xpath,
)
from lib.vrf_types import typed

# the BGP of vrf default, the instance of the default VRF
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
# the key of the base instance in blocks()
BASE = ""
# bgpd's vrfId of an instance that is linked to no VRF
UNLINKED = -1


def vrf_entry(name, linux_vrf=None, bgp=None):
    """The merge data of the vrf entry name, with its linux-vrf and its BGP
    where given, and the type its BGP asks (tenant where it leaks with the
    VPN table)."""
    entry = {"name": name}
    if linux_vrf is not None:
        entry["linux-vrf"] = linux_vrf
    if bgp is not None:
        entry["frr-bgp:bgp"] = bgp
    return typed({VRF_LIST: [entry]})


def replacing(router, tree):
    """The edits that make router's vrf entries those of tree (a document of
    the vrf list, typed as its content asks): each entry replaced whole,
    each other one removed."""
    return vrf_list_edits(vrf_entries(router), typed(tree).get(VRF_LIST, []))


def keeping_default(router, tree):
    """The edits that make router's vrf entries but default those of tree
    (a document of the vrf list, typed as its content asks): each entry
    replaced whole, each other one removed, vrf default (its BGP, the
    instance of the default VRF) left as it is. tree's own entry of vrf
    default, where it has one, is refused."""
    entries = typed(tree).get(VRF_LIST, [])
    assert all(entry["name"] != "default" for entry in entries), tree
    running = [e for e in vrf_entries(router) if e["name"] != "default"]
    return vrf_list_edits(running, entries)


def tenant_path(name):
    "The path of the BGP of the vrf entry name."
    return "/frr-vrf:vrf[name='%s']/frr-bgp:bgp" % name


def nested(path, value):
    "The JSON of a leaf path below an instance."
    out = value
    for part in reversed(path.split("/")):
        out = {part: out}
    return out


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None, at most count times wait seconds
    apart (topotest.run_and_expect()). Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def blocks(router):
    """The instances of bgpd's state text: "vrf NAME" (BASE for the base
    instance, "view NAME" for a view) to the lines of its block, its
    `router bgp` line first, each line stripped."""
    out = router.vtysh_cmd("show bgp state-text")
    found = {}
    current = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("router bgp "):
            words = line.split()
            current = BASE
            for kind in ("vrf", "view"):
                if kind in words:
                    current = "%s %s" % (kind, words[words.index(kind) + 1])
            found[current] = [line]
        elif current is not None:
            found[current].append(line)
            if line == "exit":
                current = None
    return found


def vrfs(router):
    """bgpd's instances of the base and VRFs (show bgp vrfs json), by VRF
    name. None where the show printed no list of instances."""
    out = router.vtysh_json("show bgp vrfs json")
    if out is None or "vrfs" not in out:
        return None
    return out["vrfs"]


def ifindex(router, device):
    "The kernel's index of device in router, None where it has none."
    out = router.cmd("ip -j link show dev %s 2>/dev/null" % device)
    try:
        return json.loads(out)[0]["ifindex"]
    except (ValueError, IndexError, KeyError):
        return None


def make_vrf(router, name, table, address):
    """A Linux VRF name with routing table table and a dummy interface in it
    that has address (a /32), so that zebra gives the VRF a router-id."""
    router.cmd_raises("ip link add %s type vrf table %d" % (name, table))
    router.cmd_raises("ip link set %s up" % name)
    router.cmd_raises("ip link add %s-if type dummy" % name)
    router.cmd_raises("ip link set %s-if master %s" % (name, name))
    router.cmd_raises("ip addr add %s/32 dev %s-if" % (address, name))
    router.cmd_raises("ip link set %s-if up" % name)


def delete_vrf(router, name):
    "The Linux VRF name and its dummy interface go."
    router.cmd_raises("ip link del %s-if" % name)
    router.cmd_raises("ip link del %s" % name)


def origin_vrfs(router, *names):
    """The Linux VRFs of the vrf entries from which a peer exports its VPN
    routes, one vrf entry per route distinguisher: a model bgpd has no VPN
    network of its own. Made before the peer's daemons start."""
    for number, name in enumerate(names, 1):
        make_vrf(router, name, 900 + number, "10.254.0.%d" % number)


# the vrf entries of r2 in leak/ and ibgp_pe/, by the number of their RD
ORIGINS = ("origin1", "origin2", "origin9")


def origin_network(router, name, prefix, present):
    """The network prefix of the vrf entry name, from which router exports a VPN
    route, configured or removed (the route sent or withdrawn)."""
    if present:
        tree = {"address-family": {"ipv4-unicast": {"network": [{"prefix": prefix}]}}}
        edit_ok(router, "merge", vrf_xpath(name), vrf_entry(name, bgp=tree))
    else:
        edit_ok(
            router,
            "remove",
            vrf_xpath(name, "/frr-bgp:bgp/address-family/ipv4-unicast")
            + "/network[prefix='%s']" % prefix,
        )


def instance_is(router, vrf, want):
    """A check: bgpd's instance of the VRF vrf has the values of want
    (show bgp vrfs json, "vrfId" UNLINKED for an instance without its VRF;
    want None: bgpd runs no instance of vrf)."""

    def check():
        instances = vrfs(router)
        if instances is None:
            return "%s: no list of bgpd's instances" % router.name
        got = instances.get(vrf)
        if want is None:
            return (
                None if got is None else "bgpd runs an instance of %s: %s" % (vrf, got)
            )
        if got is None:
            return "bgpd runs no instance of %s" % vrf
        differ = {key: got.get(key) for key in want if got.get(key) != want[key]}
        return None if not differ else "%s: %s where %s was due" % (vrf, differ, want)

    return check


def linked(router, vrf, **want):
    """The values of an instance of vrf linked to the kernel's VRF device
    vrf as it is now (for instance_is())."""
    want["vrfId"] = ifindex(router, vrf)
    assert want["vrfId"] is not None, "%s has no VRF device %s" % (router.name, vrf)
    return want


def backend(router, present=True):
    "A check: bgpd is (present) or is not a backend of router's mgmtd."

    def check():
        out = router.vtysh_cmd("show mgmt backend-adapter all")
        if ("bgpd" in out) == present:
            return None
        return "bgpd %s a backend of mgmtd: %s" % (
            "is not" if present else "is still",
            out,
        )

    return check


def write_file(router, path, content):
    "Write a file in router that the daemons can read: mgmtd runs as frr."
    fname = topotest.get_file(content)
    try:
        router.cmd_raises("cp %s %s" % (fname, path))
        router.cmd_raises("chown frr:frr %s && chmod 0644 %s" % (path, path))
    finally:
        os.unlink(fname)


def cold_start(router, check, what, *, peers):
    """write memory, then a restart of all of router's daemons, which load
    the saved file: check passes after it. The topology's r1/frr.conf goes
    back in place at the end, so that a later start of a daemon does not
    load the saved tree. peers: the (peer router,
    address of router) whose sessions must be new before check runs
    (lib/bgp_restart_peers.py), so that a check at a peer reads what the
    new bgpd sent."""
    before = sessions_before(peers) if peers is not NO_PEERS else None
    try:
        assert "[OK]" in router.vtysh_cmd("write memory")
        router.stop()
        # the start would flush every address, also those a test gave a
        # VRF's interface by hand: they are the topology, not configuration
        router.net.skip_remove_ips = True
        router.start()
        config_loads_ok(router)
        wait_for(backend(router), "bgpd did not come back")
        if peers is not NO_PEERS:
            wait_sessions_back(peers, before)
        wait_for(check, what, count=90)
    finally:
        with open(os.path.join(CWD, "r1", "frr.conf")) as conf:
            write_file(router, "/etc/frr/frr.conf", conf.read())


# peers of a restart whose checks read the restarted router alone: there is
# no session at a peer that could show its old state
NO_PEERS = ()


def restart_bgpd(router, *, peers):
    """Stop and start router's bgpd: a model bgpd takes mgmtd's running at
    its start. The start loads /etc/frr/frr.conf again, which holds no
    BGP (r1/frr.conf). peers: as for cold_start()."""
    before = sessions_before(peers) if peers is not NO_PEERS else None
    router.net.killRouterDaemons(["bgpd"])
    wait_for(backend(router, present=False), "bgpd did not stop")
    router.net.startRouterDaemons(["bgpd"])
    config_loads_ok(router)
    wait_for(backend(router), "bgpd did not come back")
    if peers is not NO_PEERS:
        wait_sessions_back(peers, before)


def announce_next_hop(router, peer, address):
    """router announces its routes to peer with the next hop address, set by
    the export route-map NEXTHOP of peer's IPv4 unicast."""
    action = {
        "action": "frr-route-map:ipv4-next-hop",
        "rmap-set-action": {"ipv4-address": address},
    }
    entry = {"sequence": 10, "action": "permit", "set-action": [action]}
    family = {"ipv4-unicast": {"export-route-map": "NEXTHOP"}}
    bgp = {"neighbor": [{"address": peer, "address-family": family}]}
    tree = {
        "frr-route-map:lib": {"route-map": [{"name": "NEXTHOP", "entry": [entry]}]},
        "frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": bgp}],
    }
    native_edit_ok(router, "merge", "/", typed_on(router, tree))


def neighbor(router, address):
    """bgpd's answer about one neighbor (show bgp neighbors X json), None
    where the show failed or did not show that neighbor."""
    reply = router.vtysh_json("show bgp neighbors %s json" % address)
    if reply is None:
        return None
    return reply.get(address)


def session(router, address):
    """What tells one session from the next at router: its NOTIFICATIONs
    received and its count of established sessions. None where bgpd did
    not show the neighbor."""
    got = neighbor(router, address)
    if got is None:
        return None
    return {
        "notes": got.get("messageStats", {}).get("notificationsRecv", 0),
        "connections": got.get("connectionsEstablished", 0),
    }


def established(router, address, up=True):
    "A check: router's session to address is (up) or is not Established."

    def check():
        got = neighbor(router, address)
        if got is None:
            return "%s: no answer about the neighbor %s" % (router.name, address)
        if (got.get("bgpState") == "Established") == up:
            return None
        return "%s: the session to %s is %s" % (
            router.name,
            address,
            got.get("bgpState"),
        )

    return check


def same_session(router, address, before):
    """A check: the session of before (session()) is still the one at
    router, Established, with no NOTIFICATION more."""

    def check():
        got = neighbor(router, address)
        if got is None or got.get("bgpState") != "Established":
            return "%s: the session to %s is down" % (router.name, address)
        now = session(router, address)
        if now != before:
            return "%s: the session to %s was replaced: %s -> %s" % (
                router.name,
                address,
                before,
                now,
            )
        return None

    return check
