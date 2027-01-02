#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Topology and helpers of the test_owned_macs_*.py modules.

Which MACs are a node's own, bridge domain by bridge domain: a device's MAC
refuses a peer's route in the bridge domain the device is part of, and in no
other.

Three leaves and a spine route reflector on one segment. Each leaf has a
VLAN-aware bridge with one VXLAN device for the VNIs 100 (VLAN 100) and 200
(VLAN 200). All gateways of the fabric use one anycast MAC: leaf1 is the
gateway of bridge domain 100 and has 200 on layer 2 only, leaf2 is the gateway
of 200 and has 100 on layer 2 only, leaf3 has both on layer 2 only. h1 and b1
are hosts of bridge domain 200 behind leaf1.

Hand-built routes come from ExaBGP 6 in the spine's namespace, an iBGP
neighbor of leaf2, with the helpers of
bgp_evpn_irb_edge/irb_receive_common.py.
"""

import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

# pylint: disable=W0611
from irb_edge_common import (
    ROOT,
    VPLS,
    access_port,
    add_macvlan,
    add_svi,
    addr,
    base_dataplane,
    bd,
    bridge_local,
    edit_ok,
    expect,
    holds,
    keep_learned_neighbors,
    local_fdb,
    services,
    set_leaf,
    stop_checked,
    vip,
    vpls,
    zebra_mac,
)
from irb_receive_common import (
    EXABGP6,
    INJ_IP,
    check_fdb_local,
    check_fdb_not_on_vxlan,
    check_fdb_remote,
    check_refused,
    check_remote_mac,
    fdb_is_remote,
    fdb_rows,
    inject,
    link_mac,
    receive_state,
    reload_injector,
    route,
    stop_injector,
)

LEAF_LO = {
    "leaf1": "10.10.10.10",
    "leaf2": "10.30.30.30",
    "leaf3": "10.40.40.40",
}
BRIDGE_MAC = {
    "leaf1": "02:be:ef:00:01:01",
    "leaf2": "02:be:ef:00:02:01",
    "leaf3": "02:be:ef:00:03:01",
}
# the gateway MAC of the whole fabric
ANYCAST_MAC = "02:00:00:00:00:01"
# host: its leaf's port and its address
HOSTS = {"h1": "10.0.200.11", "b1": "10.0.200.12"}


def build_topo(tgen):
    "The leaves and the spine on s1, h1 and b1 each on a port of leaf1."
    switch = tgen.add_switch("s1")
    for name in ("leaf1", "leaf2", "leaf3", "spine"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    for i, (host, ip) in enumerate(HOSTS.items()):
        tgen.add_host(host, "%s/24" % ip, "via %s" % vip(200))
        switch = tgen.add_switch("s%d" % (i + 2))
        switch.add_link(tgen.gears["leaf1"])
        switch.add_link(tgen.gears[host])


def gateway(vni):
    "The bridge domain of vni with an anycast set on its SVI."
    return vpls(
        vni,
        {
            "unsolicited-neighbor-learning": "enable",
            "anycast": [{"name": "gw", "mac": ANYCAST_MAC, "ipv4": [vip(vni)]}],
        },
    )


def dataplane(leaf, vni):
    "The bridge, and the SVI of the bridge domain vni if leaf is its gateway."
    base_dataplane(leaf, local=LEAF_LO[leaf.name])
    # else the bridge takes the lowest MAC of its ports, a case's one too
    leaf.cmd_raises("ip link set bridge address %s" % BRIDGE_MAC[leaf.name])
    if vni:
        svi = add_svi(leaf, vni, ANYCAST_MAC)
        addr(leaf, svi, vip(vni) + "/24")
        local_fdb(leaf, ANYCAST_MAC, vni)
    if leaf.name == "leaf1":
        for i in range(len(HOSTS)):
            access_port(leaf, "leaf1-eth%d" % (i + 1), 200)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not os.path.exists(EXABGP6):
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    gateways = {"leaf1": 100, "leaf2": 200, "leaf3": None}
    for name, router in tgen.routers().items():
        if name in gateways:
            dataplane(router, gateways[name])
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    keep_learned_neighbors(tgen)
    tgen.start_router()
    # the start of a router takes the addresses off its devices
    tgen.gears["spine"].cmd_raises("ip addr add %s/24 dev spine-eth0" % INJ_IP)
    for name, vni in gateways.items():
        if vni:
            edit_ok(tgen.gears[name], "merge", ROOT, services(gateway(vni)))
    expect(check_ready, tgen, count=60)


def teardown_module(_mod):
    stop_injector()
    stop_checked(get_topogen())


def running():
    """The topology, with all daemons alive. A case that failed skips none
    behind it: each one starts from the state of setup_module() and goes back
    to it."""
    tgen = get_topogen()
    for name, router in tgen.routers().items():
        problem = router.check_router_running()
        assert not problem, "%s: %s" % (name, problem)
    return tgen


def check_ready(tgen):
    """Every leaf has the other two as VTEPs of both VNIs, and each gateway has
    its set's MAC as its own."""
    for name in LEAF_LO:
        want = {lo for other, lo in LEAF_LO.items() if other != name}
        for vni in (100, 200):
            r = check_vteps(tgen.gears[name], vni, want)
            if r:
                return r
    for name, vni in (("leaf1", 100), ("leaf2", 200)):
        m = zebra_mac(tgen.gears[name], vni, ANYCAST_MAC) or {}
        if m.get("type") != "local" or not m.get("irb"):
            return "%s vni %d: gateway MAC is %s" % (name, vni, m)
    return None


def check_vteps(leaf, vni, want):
    out = leaf.vtysh_cmd("show evpn vni %d json" % vni, isjson=True)
    have = {
        v.get("ip") if isinstance(v, dict) else v for v in out.get("remoteVteps", [])
    }
    if have == want:
        return None
    return "%s vni %d: remote VTEPs %s, expected %s" % (leaf.name, vni, have, want)


def check_bgp_mac(leaf, vni, mac, nexthop):
    "bgpd on leaf has a route of mac in vni with nexthop."
    out = leaf.vtysh_cmd(
        "show bgp l2vpn evpn route vni %d mac %s json" % (vni, mac), isjson=True
    )
    if '"%s"' % nexthop in json.dumps(out):
        return None
    return "%s vni %d: no route of %s from %s: %s" % (leaf.name, vni, mac, nexthop, out)


def refused(leaf, vni):
    "How many routes of peers leaf refused in vni for the MAC of a device."
    return receive_state(leaf, vni).get("device-mac", 0)


def check_refused_more(leaf, vni, before):
    now = refused(leaf, vni)
    if now > before:
        return None
    return "%s vni %d: device-mac is %d, as before" % (leaf.name, vni, now)


def check_installed(leaf, vni, mac, vid=None, static=False):
    "The route of mac is in: remote in zebra, on vxlan0 in the kernel."
    return check_remote_mac(leaf, vni, mac, True) or check_fdb_remote(
        leaf, mac, vid or vni, static
    )


def check_out(leaf, vni, mac, vid=None):
    "The route of mac is refused: not remote in zebra, not on vxlan0."
    return check_remote_mac(leaf, vni, mac, False) or check_fdb_not_on_vxlan(
        leaf, mac, vid or vni
    )


def check_link(leaf, dev, mac, master=None):
    """zebra has dev, with mac and as port of the bridge master, each if it is
    given."""
    # of zebra alone: a case may have stopped bgpd
    out = leaf.vtysh_cmd("show interface %s json" % dev, isjson=True, daemon="zebra")
    have = out.get(dev, {})
    if not have or (mac and have.get("hardwareAddress") != mac):
        return "%s %s: %s, expected MAC %s" % (leaf.name, dev, have, mac)
    if master and have.get("masterInterface") != master:
        return "%s %s: %s, expected port of %s" % (leaf.name, dev, have, master)
    return None


def add_dummy(leaf, dev, mac):
    leaf.cmd_raises("ip link add %s address %s type dummy" % (dev, mac))
    leaf.cmd_raises("ip link set %s addrgenmode none" % dev)
    leaf.cmd_raises("ip link set %s up" % dev)
    expect(check_link, leaf, dev, mac)


def enter_bridge(leaf, dev, vids=(100, 200)):
    "dev becomes a port of the bridge, in the VLANs vids."
    leaf.cmd_raises("ip link set %s master bridge" % dev)
    for vid in vids:
        leaf.cmd_raises("bridge vlan add vid %d dev %s" % (vid, dev))


def zebra_log(leaf):
    return leaf.run("cat %s/zebra.log" % leaf.gearlogdir).splitlines()


def refusal_names(leaf, since, mac):
    """The device each refusal of mac named, of the lines of zebra's log
    behind the line since, None where it named none."""
    out = []
    for line in zebra_log(leaf)[since:]:
        m = re.search(r"VNI \d+: refused .*: MAC %s .* VTEP \S+(.*)$" % mac, line)
        if m:
            name = re.search(r" interface (\S+)", m.group(1))
            out.append(name.group(1) if name else None)
    return out
