# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Shared topology, dataplane and checks of the bgp_evpn_irb_edge modules.

Two leaves and a spine route reflector without VNIs on one segment, plus a
host behind each leaf (h1 on leaf1-eth1, h2 on leaf2-eth1). The spine is the
vantage point for what a leaf sends: a leaf's table also holds the other
leaf's routes for the same anycast MACs.

Each leaf has VRF t10, a VLAN-aware bridge and one VXLAN device carrying
VNI 100 (VLAN 100) and VNI 200 (VLAN 200). Two IRB layouts:

- mode 2 (unique-on-interface svi): the SVI carries the leaf's unique MAC and
  address, the anycast set lives on a macvlan gw<vni> with the RFC 9135
  auto MAC 00:00:5e:00:01:01.
- mode 1 (anycast only): the SVI carries the shared MAC and address on
  both leaves, with unsolicited neighbor learning.

The bridge domains are configured as frr-services JSON through the
MD-CLI's edit command. bgpd runs in model mode: each node's BGP instance
is the vrf entry default of its frr.conf.
"""

import copy
import ipaddress
import json
import os
import re
import subprocess
import time
from functools import partial

from scapy.all import rdpcap
from scapy.layers.l2 import Ether

from lib import topotest
from lib.evpn import evpn_verify_vni_remote_vteps
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import Topogen

# pylint: disable=W0611
from lib.mgmt_edit import (
    config,
    datastore,
    edit_ok,
    edit_refused,
    edits_ok,
    rejections,
    vrf_edits,
    vrf_xpath,
    vtysh_ok,
    typed_merge,
)

CWD = os.path.dirname(os.path.realpath(__file__))

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
VRF = "/frr-vrf:vrf"
T10 = VRF + "[name='T10']"
VPLS = ROOT + "/vpls[name='{}']"
DAD = ROOT + '/domain[name="dc"]/evpn/duplicate-address-detection'
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"

LEAVES = ("leaf1", "leaf2")
LEAF_IDX = {"leaf1": 1, "leaf2": 2}
LEAF_LO = {"leaf1": "10.10.10.10", "leaf2": "10.30.30.30", "spine": "10.20.20.20"}

VMAC4 = "00:00:5e:00:01:01"
VMAC6 = "00:00:5e:00:02:01"
VLL = "fe80::1"

HOSTS = {
    "h1": {"leaf": "leaf1", "vni": 100, "ip": "10.0.100.10"},
    "h2": {"leaf": "leaf2", "vni": 200, "ip": "10.0.200.20"},
}

MEM_IRB = "EVPN IRB advertisement entry"

MAC_RE = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def bd(vni):
    "The bridge domain name of a VNI."
    return "bd%d" % vni


def unique_mac(leaf, vni):
    return "02:be:ef:00:%02x:%02x" % (LEAF_IDX[leaf], vni & 0xFF)


def unique_ip(leaf, vni):
    return "10.0.%d.%d" % (vni, 10 + LEAF_IDX[leaf])


def unique_ip6(leaf, vni):
    return "2001:db8:%d::%d" % (vni, 10 + LEAF_IDX[leaf])


def unique_ll(leaf, vni):
    return "fe80::%d:%d" % (vni, 10 + LEAF_IDX[leaf])


def vip(vni):
    return "10.0.%d.1" % vni


def vip6(vni):
    return "2001:db8:%d::1" % vni


def eui64_ll(mac):
    "The kernel's EUI-64 link-local for mac."
    b = [int(x, 16) for x in mac.split(":")]
    b[0] ^= 0x02
    w = [b[0] << 8 | b[1], b[2] << 8 | 0xFF, 0xFE << 8 | b[3], b[4] << 8 | b[5]]
    return str(ipaddress.IPv6Address("fe80::%x:%x:%x:%x" % tuple(w)))


def any_mac(vni):
    "The shared MAC of a mode 1 bridge domain, on the SVI of both leaves."
    return "02:00:00:00:%02x:01" % (vni & 0xFF)


#
# topology
#


def build_topo(tgen):
    "Leaves and spine on s1, a host behind each leaf."
    switch = tgen.add_switch("s1")
    for name in ("leaf1", "leaf2", "spine"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    for i, (host, h) in enumerate(sorted(HOSTS.items())):
        tgen.add_host(host, "%s/24" % h["ip"], "via %s" % vip(h["vni"]))
        switch = tgen.add_switch("s%d" % (i + 2))
        switch.add_link(tgen.gears[h["leaf"]])
        switch.add_link(tgen.gears[host])


def bgp_merge(leaf, bgp):
    "A merge of bgp into the BGP instance of leaf's vrf default."
    edits_ok(leaf, [typed_merge(leaf, "default", {"frr-bgp:bgp": bgp})])


def neighbor_set(leaf, address, path, value):
    """Set the leaf (or leaf-list) at path below neighbor address of the
    BGP instance of leaf's vrf default with a merge. value None removes
    what path names, which may end in a predicate ("leaf-list[.='6']")."""
    if value is None:
        edit_ok(leaf, "remove", "%s/neighbor[address='%s']/%s" % (BGP, address, path))
        return
    node = value
    for part in reversed(path.split("/")):
        node = {part: node}
    node["address"] = address
    bgp_merge(leaf, {"neighbor": [node]})


def ip_vrf(leaf, l3vni, router_id=None, families=(), vrf="T10"):
    """Make the vrf entry vrf an EVPN IP-VRF with L3VNI l3vni and a BGP
    instance (router_id its router ID), advertising the routes of
    families ("ipv4", "ipv6") as IP prefix routes."""
    bgp = {"autonomous-system": 65000}
    if router_id:
        bgp["router-id"] = router_id
    evpn = {"l3vni": l3vni}
    if families:
        evpn["ip-prefix-routes"] = {f: {"advertise": "enable"} for f in families}
    entry = {
        "name": vrf,
        "type": "tenant",
        "frr-bgp:bgp": bgp,
        "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": evpn}]},
    }
    edit_ok(leaf, "merge", vrf_xpath(vrf), {"frr-vrf:vrf": [entry]})


def set_dad(leaf, dad):
    """Set the leaves of dad (detect, max-moves, detection-time, freeze) of
    domain dc's duplicate address detection in one commit, a value None
    removes that leaf."""
    edits = [("remove", "%s/%s" % (DAD, k), None) for k, v in dad.items() if v is None]
    keep = {k: v for k, v in dad.items() if v is not None}
    if keep:
        node = {"duplicate-address-detection": keep}
        edits.append(
            ("merge", ROOT, {MODULE: {"domain": [{"name": "dc", "evpn": node}]}})
        )
    edits_ok(leaf, edits)


def start(mod, dataplane):
    """Start the topology, run dataplane(leaf) on each leaf, load frr.conf
    and start the daemons, bgpd in model mode."""
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        if rname != "spine":
            dataplane(router)
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % rname),
            extra_daemons=[("bgpd", "--model")],
        )
    keep_learned_neighbors(tgen)
    tgen.start_router()
    return tgen


def stop_checked(tgen):
    """Stop the topology, then fail on a stream bounds warning in a zebra
    log (EC_LIB_STREAM, "Attempt to ... out of bounds"): a ZAPI decoder
    that reads past the end of its message installs every route and so
    passes every check of the state."""
    logs = {
        n: os.path.join(r.gearlogdir, "zebra.log") for n, r in tgen.routers().items()
    }
    tgen.stop_topology()
    found = {}
    for name, log in logs.items():
        if os.path.exists(log):
            with open(log, errors="replace") as f:
                found[name] = sum("out of bounds" in line for line in f)
    assert not any(found.values()), "stream bounds warnings of zebra: %s" % found


def keep_learned_neighbors(tgen):
    """No periodic GC of the neighbors the nodes learn while a module
    runs, whatever else runs on the machine (topotest.neigh_gc_stale_time),
    and a confirmed neighbor goes STALE after the kernel's default time
    wherever the module runs (topotest.neigh_reachable_time). add_svi()
    and add_macvlan() do the same for the devices they make."""
    for gear in tgen.gears.values():
        topotest.neigh_gc_stale_time(gear)
        topotest.neigh_reachable_time(gear)


#
# dataplane
#


# The FDB ageing time of the leaves' bridges, in centiseconds as
# IFLA_BR_AGEING_TIME carries it (the default 300 s reads 30000): one day,
# longer than any module runs.
BRIDGE_AGEING = 24 * 3600 * 100


def add_bridge(leaf):
    """The VLAN-aware bridge "bridge", without STP and multicast snooping,
    up. A MAC it learns stays until it moves or a test deletes it: with the
    default ageing time of 300 s a host's MAC ages out while the module
    runs, the leaf withdraws the host's type-2 routes, and an EVPN route
    count or set read before that no longer matches, depending on how long
    the module took to get there. Ageing time 0 is not "never": the
    kernel's br_fdb_update() learns nothing while the hold time is 0 and
    the bridge floods every frame. Static entries would pin only the MACs
    known at setup and take them out of learning. A test that needs a MAC
    to age out sets the ageing time on the bridge itself."""
    leaf.cmd_raises("ip link add bridge type bridge stp_state 0 vlan_filtering 1")
    leaf.cmd_raises("ip link set bridge type bridge mcast_snooping 0")
    leaf.cmd_raises("ip link set bridge type bridge ageing_time %d" % BRIDGE_AGEING)
    out = json.loads(leaf.cmd_raises("ip -d -j link show dev bridge"))
    got = out[0]["linkinfo"]["info_data"].get("ageing_time")
    assert got == BRIDGE_AGEING, "%s bridge: ageing_time %s, expected %d" % (
        leaf.name,
        got,
        BRIDGE_AGEING,
    )
    leaf.cmd_raises("ip link set bridge addrgenmode none")
    leaf.cmd_raises("ip link set bridge up")


def base_dataplane(leaf, vnis=(100, 200), local=None):
    """VRF t10, the VLAN-aware bridge and the VXLAN device carrying the
    VNIs, with local (the leaf's loopback unless given) as local address."""
    local = local or LEAF_LO[leaf.name]
    leaf.cmd_raises("ip link add t10 type vrf table 10")
    leaf.cmd_raises("ip link set t10 up")
    add_bridge(leaf)
    leaf.cmd_raises(
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % local
    )
    leaf.cmd_raises("ip link set vxlan0 master bridge addrgenmode none")
    leaf.cmd_raises("bridge link set dev vxlan0 vlan_tunnel on")
    leaf.cmd_raises("bridge link set dev vxlan0 learning off")
    leaf.cmd_raises("bridge vlan del vid 1 dev vxlan0")
    for vni in vnis:
        vni_map(leaf, vni)
        leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % vni)
    leaf.cmd_raises("ip link set vxlan0 up")
    leaf.cmd_raises("sysctl -w net.ipv4.ip_forward=1")
    leaf.cmd_raises("sysctl -w net.ipv4.conf.all.forwarding=1")
    leaf.cmd_raises("sysctl -w net.ipv6.conf.all.forwarding=1")


def vni_map(leaf, vni, add=True):
    "Map VLAN vni to VNI vni on vxlan0, or remove the mapping."
    if add:
        leaf.cmd_raises("bridge vlan add vid %d dev vxlan0" % vni)
        leaf.cmd_raises(
            "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vni, vni)
        )
    else:
        leaf.cmd_raises("bridge vlan del vid %d dev vxlan0" % vni)


def add_svi(leaf, vni, mac, vrf="t10", up=True, addrgen=True):
    dev = "vlan%d" % vni
    leaf.cmd_raises("ip link add link bridge name %s type vlan id %d" % (dev, vni))
    leaf.cmd_raises("ip link set %s address %s" % (dev, mac))
    if not addrgen:
        leaf.cmd_raises("ip link set %s addrgenmode none" % dev)
    if vrf:
        leaf.cmd_raises("ip link set %s master %s" % (dev, vrf))
    leaf.cmd_raises("sysctl -w net.ipv4.conf.%s.arp_ignore=1" % dev)
    topotest.neigh_gc_stale_time(leaf, devs=[dev])
    topotest.neigh_reachable_time(leaf, devs=[dev])
    if up:
        leaf.cmd_raises("ip link set %s up" % dev)
    return dev


def add_macvlan(leaf, name, link, mac, up=True, mode="private"):
    "A macvlan name on link with mac in VRF t10, in mode (private, bridge, ...)."
    leaf.cmd_raises(
        "ip link add link %s name %s type macvlan mode %s" % (link, name, mode)
    )
    leaf.cmd_raises("ip link set %s address %s addrgenmode none" % (name, mac))
    leaf.cmd_raises("ip link set %s master t10" % name)
    leaf.cmd_raises("sysctl -w net.ipv4.conf.%s.arp_ignore=1" % name)
    topotest.neigh_gc_stale_time(leaf, devs=[name])
    topotest.neigh_reachable_time(leaf, devs=[name])
    if up:
        leaf.cmd_raises("ip link set %s up" % name)
    return name


def addr(leaf, dev, prefix, add=True):
    "Add or delete an address, IPv6 without DAD."
    if add:
        extra = " nodad" if ":" in prefix else ""
        leaf.cmd_raises("ip addr add %s dev %s%s" % (prefix, dev, extra))
    else:
        leaf.cmd_raises("ip addr del %s dev %s" % (prefix, dev))


def local_fdb(leaf, mac, vid):
    """Make mac a local FDB hit of the bridge on vid: frames to a gateway or
    SVI MAC other than the bridge's own would flood fabric-wide."""
    leaf.cmd_raises("bridge fdb replace %s dev bridge vlan %d self local" % (mac, vid))


#
# the local delivery of a set's MAC: the bridge's own entry while the node
# serves, zebra's drop filter on the SVI's clsact ingress while it does not
#

# zebra's preference on the SVI's clsact ingress
DELIVERY_PREF = 16


def delivery_handle(mac):
    "zebra's handle of the drop filter of a VRRP MAC: 0x5e0001VV, 0x5e0002VV."
    octets = [int(x, 16) for x in mac.split(":")]
    return 0x5E000000 | (octets[4] << 8) | octets[5]


def ingress_filters(node, dev):
    """The filters of dev's clsact ingress: a sorted list of (preference,
    protocol, handle, dst_mac, gact drop actions)."""
    raw = node.cmd_raises("tc -j filter show dev %s ingress" % dev).strip()
    found = []
    for f in json.loads(raw or "[]"):
        opts = f.get("options")
        if not opts or "handle" not in opts:
            continue
        handle = opts["handle"]
        if isinstance(handle, str):
            handle = int(handle, 0)
        drops = [
            a
            for a in opts.get("actions", [])
            if a.get("kind") == "gact"
            and a.get("control_action", {}).get("type") == "drop"
        ]
        found.append(
            (
                f.get("pref"),
                f.get("protocol"),
                handle,
                opts.get("keys", {}).get("dst_mac"),
                len(drops),
            )
        )
    return sorted(found)


def zebra_filter(mac):
    "The ingress_filters() entry of zebra's drop filter for mac."
    return (DELIVERY_PREF, "all", delivery_handle(mac), mac, 1)


def bridge_local(node, mac, vid):
    "The bridge's own entries of mac on vid."
    out = json.loads(node.cmd_raises("bridge -j fdb show br bridge") or "[]")
    return [
        e
        for e in out
        if e.get("mac") == mac and e.get("vlan") == vid and e.get("ifname") == "bridge"
    ]


def check_delivery(node, mac, serving, vni, dev=None):
    """The local delivery of mac on node: serving, the bridge's own entry
    and no filter of zebra's for it; not serving, zebra's drop filter on
    the SVI's clsact ingress, exactly once, and no entry of the bridge."""
    filters = [f for f in ingress_filters(node, dev or "vlan%d" % vni) if f[3] == mac]
    local = bridge_local(node, mac, vni)
    if serving:
        if not local or filters:
            return "%s %s: serving, but local entry %s, filters %s" % (
                node.name,
                mac,
                local,
                filters,
            )
        return None
    if filters != [zebra_filter(mac)] or local:
        return "%s %s: not serving, but filters %s (expected %s), local entry %s" % (
            node.name,
            mac,
            filters,
            [zebra_filter(mac)],
            local,
        )
    return None


def access_port(leaf, port, vid):
    leaf.cmd_raises("ip link set %s master bridge" % port)
    leaf.cmd_raises("bridge vlan del vid 1 dev %s" % port)
    leaf.cmd_raises("bridge vlan add vid %d dev %s pvid untagged" % (vid, port))
    leaf.cmd_raises("ip link set %s up" % port)


def mode2_devices(leaf, vni):
    "SVI with the unique MAC and address, macvlan gw<vni> with the anycast set."
    name = leaf.name
    svi = add_svi(leaf, vni, unique_mac(name, vni))
    addr(leaf, svi, unique_ip(name, vni) + "/24")
    gw = add_macvlan(leaf, "gw%d" % vni, svi, VMAC4)
    addr(leaf, gw, vip(vni) + "/32")
    local_fdb(leaf, unique_mac(name, vni), vni)
    local_fdb(leaf, VMAC4, vni)


def mode1_devices(leaf, vni):
    "SVI with the shared MAC and anycast address."
    svi = add_svi(leaf, vni, any_mac(vni))
    addr(leaf, svi, vip(vni) + "/24")
    local_fdb(leaf, any_mac(vni), vni)


def host_ports(leaf):
    "The leaf's host access port, in the host's VLAN."
    for h in HOSTS.values():
        if h["leaf"] == leaf.name:
            access_port(leaf, "%s-eth1" % leaf.name, h["vni"])


#
# frr-services configuration
#


def irb_mode2(leaf, vni, **anycast):
    gw = {"name": "gw", "ipv4": [vip(vni)]}
    gw.update(anycast)
    return {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {"ipv4": {"address": [unique_ip(leaf, vni) + "/24"]}},
        "anycast": [gw],
    }


def irb_mode1(vni):
    return {
        "unsolicited-neighbor-learning": "enable",
        "anycast": [{"name": "gw", "mac": any_mac(vni), "ipv4": [vip(vni)]}],
    }


def vpls(vni, irb=None):
    "Bridge domain bd<vni> of the tenant T10."
    v = {
        "name": bd(vni),
        "vrf": "T10",
        "domain": [{"name": "dc", "evpn": {"vni": vni}}],
    }
    if irb is not None:
        v["irb"] = irb
    return v


def services(*vplss):
    """frr-services with the domain dc over vrf default and the bridge
    domains vplss of the tenant T10, whose vrf entry the stored
    configuration holds."""
    return {
        MODULE: {
            "domain": [
                {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
            ],
            "vpls": list(vplss),
        }
    }


def vpls_merge(vni, node):
    "A merge of node below bridge domain bd<vni>."
    return {MODULE: {"vpls": [dict({"name": bd(vni)}, **node)]}}


def set_leaf(leaf, vni, path, value):
    """Set one leaf below bridge domain bd<vni> with a merge. path is
    relative to the vpls, list entries are written name[key=value]."""
    node = value
    for part in reversed(path.split("/")):
        m = re.match(r"([^[]+)\[([\w-]+)=([^]]+)\]$", part)
        if m:
            entry = {m.group(2): m.group(3)}
            entry.update(node)
            node = {m.group(1): [entry]}
        else:
            node = {part: node}
    edit_ok(leaf, "merge", ROOT, vpls_merge(vni, node))


def keep_bgp(leaf, data):
    """data, the whole frr-services configuration a replace of ROOT
    writes, with what of leaf's running configuration is no service of a
    test: domain dc's duplicate address detection and the segments. The vrf
    entries, which hold the BGP instances, are no part of ROOT."""
    data = copy.deepcopy(data)
    svc = data.setdefault(MODULE, {})
    run = datastore(leaf, "running", ROOT).get(MODULE, {})
    dad = [
        d["evpn"]["duplicate-address-detection"]
        for d in run.get("domain", [])
        if d["name"] == "dc" and "duplicate-address-detection" in d.get("evpn", {})
    ]
    if dad:
        domains = svc.setdefault("domain", [{"name": "dc"}])
        dc = next(d for d in domains if d["name"] == "dc")
        dc.setdefault("evpn", {})["duplicate-address-detection"] = dad[0]
    if run.get("ethernet-segment"):
        svc.setdefault("ethernet-segment", run["ethernet-segment"])
    return data


def running_services(leaf):
    "The frr-services running config as mgmtd has it, in the form an edit of ROOT takes."
    cfg = datastore(leaf, "running", ROOT)
    assert "frr-services:services" in cfg, cfg
    return cfg


#
# checks
#


def expect(fn, *args, count=30, wait=1, **kwargs):
    _, result = topotest.run_and_expect(
        partial(fn, *args, **kwargs), None, count=count, wait=wait
    )
    assert result is None, result


def holds(fn, *args, seconds, **kwargs):
    """fn(*args, **kwargs) is None at every look for seconds, one look a
    second. Not run_and_expect(): it turns a window under 15 s into 20
    looks 3 s apart, a hold of 5 s took 60 s."""
    end = time.monotonic() + seconds
    while True:
        result = fn(*args, **kwargs)
        assert result is None, result
        if time.monotonic() >= end:
            return
        time.sleep(1)


def vni_rd(leaf, vni):
    return leaf.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True)["rd"]


def _key(prefix):
    "(mac, ip or None) of a type-2 prefix string, or None."
    if not prefix.startswith("[2]"):
        return None
    parts = re.findall(r"\[([^\]]*)\]", prefix)
    for i, p in enumerate(parts):
        if MAC_RE.fullmatch(p):
            ip = parts[i + 2] if len(parts) > i + 2 else None
            return (p, ip or None)
    return None


def type2(dut, origin, vni, rd=None):
    """{(mac, ip or None): route} of origin's type-2 routes for vni as dut
    has them, looked up under origin's RD (or rd) in the global table. None
    when origin has no RD for the VNI."""
    if rd is None:
        try:
            rd = vni_rd(origin, vni)
        except (KeyError, ValueError):
            return None
    out = dut.vtysh_cmd("show bgp l2vpn evpn route rd %s type macip json" % rd)
    try:
        table = json.loads(out)
    except ValueError:
        return {}
    # the prefixes sit below the RD key
    if isinstance(table.get(rd), dict):
        table = table[rd]
    routes = {}
    for prefix, r in table.items():
        k = _key(prefix) if isinstance(r, dict) else None
        if k:
            routes[k] = r
    return routes


def paths(route):
    "The path dicts of a route, flattened."
    found = []

    def walk(node):
        if isinstance(node, dict):
            if "extendedCommunity" in node or "nexthops" in node:
                found.append(node)
                return
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(route.get("paths", route) if isinstance(route, dict) else route)
    return found


def ecomm(path):
    e = path.get("extendedCommunity", {})
    return e.get("string", "") if isinstance(e, dict) else str(e)


STATIC = "MM:0, sticky MAC"


def check_type2(
    dut,
    origin,
    vni,
    present=(),
    absent=(),
    exact=False,
    static=True,
    must=(),
    must_not=(),
    rd=None,
    only_macs=None,
):
    """run_and_expect-compatible check of origin's type-2 routes as dut has
    them: every (mac, ip) of present is there and carries the static flag
    (MAC Mobility sticky, seq 0) when static, never the Default Gateway
    community, and the strings of must but none of must_not. No (mac, ip)
    of absent is there. exact: present is the whole set. rd overrides
    origin's RD, e.g. while origin's bgpd is down. only_macs limits the
    whole check to routes of these MACs, e.g. the IRB MACs while hosts
    are learned."""
    routes = type2(dut, origin, vni, rd)
    if routes is not None and only_macs is not None:
        routes = {k: v for k, v in routes.items() if k[0] in only_macs}
    if routes is None:
        if present:
            return "%s has no RD for VNI %d" % (origin.name, vni)
        return None
    for k in present:
        if k not in routes:
            return "%s: %s missing, have %s" % (origin.name, k, sorted(routes, key=str))
        text = json.dumps(routes[k])
        for p in paths(routes[k]):
            e = ecomm(p)
            if static and STATIC not in e:
                return "%s %s not static: %s" % (origin.name, k, e)
            if "Default Gateway" in e:
                return "%s %s has the Default Gateway community: %s" % (
                    origin.name,
                    k,
                    e,
                )
        for s in must:
            if s not in text:
                return "%s %s: %s missing in %s" % (origin.name, k, s, text)
        for s in must_not:
            if s in text:
                return "%s %s: %s found in %s" % (origin.name, k, s, text)
    for k in absent:
        if k in routes:
            return "%s: %s still there: %s" % (origin.name, k, json.dumps(routes[k]))
    if exact and set(routes) != set(present):
        return "%s: routes %s, expected exactly %s" % (
            origin.name,
            sorted(routes, key=str),
            sorted(present, key=str),
        )
    return None


def set_state(leaf, vni, kind="unique", name="gw"):
    "The advertise-state and advertise-detail of a set, from get-data."
    out = json.loads(
        leaf.vtysh_cmd("show mgmt get-data %s with-config json" % VPLS.format(bd(vni)))
    )
    for v in out.get(MODULE, {}).get("vpls", []):
        irb = v.get("irb", {})
        if kind == "unique":
            s = irb.get("unique", {})
        else:
            s = next((a for a in irb.get("anycast", []) if a["name"] == name), {})
        return s.get("advertise-state"), s.get("advertise-detail")
    return None, None


def check_set_state(leaf, vni, state, kind="unique", name="gw", detail=None):
    got, why = set_state(leaf, vni, kind, name)
    if got != state or (detail and (not why or detail not in why)):
        return "%s %s %s: %s (%s), expected %s" % (
            leaf.name,
            bd(vni),
            kind if kind == "unique" else "anycast " + name,
            got,
            why,
            state,
        )
    return None


def zebra_neigh(leaf, vni, ip):
    "zebra's EVPN neighbor entry for ip, or None."
    out = leaf.vtysh_cmd("show evpn arp-cache vni %d ip %s json" % (vni, ip))
    try:
        parsed = json.loads(out)
    except ValueError:
        return None
    if not parsed:
        return None
    return parsed.get(ip, parsed)


def zebra_mac(leaf, vni, mac):
    "zebra's EVPN MAC entry, or None."
    out = leaf.vtysh_cmd("show evpn mac vni %d mac %s json" % (vni, mac))
    try:
        parsed = json.loads(out)
    except ValueError:
        return None
    if not parsed:
        return None
    return parsed.get(mac, parsed)


def kernel_neigh(node, dev, ip):
    "The kernel neighbor entry of ip on dev as a dict, or None."
    out = node.cmd_raises("ip -j neigh show dev %s" % dev)
    try:
        for n in json.loads(out or "[]"):
            if n.get("dst") == ip:
                return n
    except ValueError:
        pass
    return None


def check_kernel_neigh(node, dev, ip, mac=None, present=True):
    n = kernel_neigh(node, dev, ip)
    if not present:
        return None if n is None else "%s: %s on %s: %s" % (node.name, ip, dev, n)
    if n is None or "lladdr" not in n:
        return "%s: no resolved %s on %s: %s" % (node.name, ip, dev, n)
    if "FAILED" in n.get("state", []) or "INCOMPLETE" in n.get("state", []):
        return "%s: %s on %s unresolved: %s" % (node.name, ip, dev, n)
    if mac and n["lladdr"] != mac:
        return "%s: %s on %s is %s, expected %s" % (
            node.name,
            ip,
            dev,
            n["lladdr"],
            mac,
        )
    return None


def ping(host, target, vrf=None):
    "run_and_expect-compatible: None when one ping gets through."
    cmd = "ping -c 1 -W 1 %s" % target
    if vrf:
        cmd = "ip vrf exec %s %s" % (vrf, cmd)
    out = host.run(cmd)
    return None if " 0% packet loss" in out else out


ECHO_CAPTURES = [0]


def echo_routers(tgen, src, target, dst, count=5):
    """{source MAC: count} of the echo requests host dst receives on its
    port while host src sends count of them to target, dst's address. A
    routed request carries the MAC of the SVI that routed it as source, so
    this names the nodes that routed. src must reach target already (a
    reply came back), so that no request waits for a neighbor entry."""
    ECHO_CAPTURES[0] += 1
    node = tgen.gears[dst]
    path = os.path.join(tgen.logdir, "echo-%s-%d.pcap" % (dst, ECHO_CAPTURES[0]))
    proc = start_capture(
        node, "%s-eth0" % dst, path, "icmp[icmptype] == icmp-echo and dst %s" % target
    )
    try:
        tgen.gears[src].run("ping -c %d -i 0.2 -W 1 %s" % (count, target))
    finally:
        stop_capture(node, proc, path)
    out = {}
    for pkt in rdpcap(path):
        out[pkt[Ether].src] = out.get(pkt[Ether].src, 0) + 1
    return out


#
# traffic and netlink events through a transition
#

# Echo requests every interval seconds to target until stdin closes, then
# {"interval", "sent": [[seq, time], ...], "replies": [seq, ...]} as JSON.
PINGER = r"""
import json, os, select, socket, struct, sys, time

target, interval = sys.argv[1], float(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
ident = os.getpid() & 0xFFFF


def csum(b):
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    t = (t >> 16) + (t & 0xFFFF)
    return ~(t + (t >> 16)) & 0xFFFF


sent, replies, seq, nxt = [], set(), 0, time.monotonic()
print("ready", flush=True)
while True:
    now = time.monotonic()
    if now >= nxt:
        seq += 1
        body = b"frr-pinger-body!"
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
        pkt = struct.pack("!BBHHH", 8, 0, csum(hdr + body), ident, seq) + body
        try:
            s.sendto(pkt, (target, 0))
        except OSError:
            pass
        sent.append((seq, now))
        nxt += interval
        continue
    r, _, _ = select.select([s, sys.stdin], [], [], nxt - now)
    if sys.stdin in r and not sys.stdin.readline():
        break
    if s in r:
        data = s.recv(2048)
        ihl = (data[0] & 0xF) * 4
        typ, _, _, rid, rseq = struct.unpack("!BBHHH", data[ihl : ihl + 8])
        if typ == 0 and rid == ident:
            replies.add(rseq)
print(json.dumps({"interval": interval, "sent": sent, "replies": sorted(replies)}))
"""


class Pinger:
    """Echo requests from host to target every interval seconds, from now
    until stop(). Sequence numbers start at 1."""

    def __init__(self, host, target, interval=0.05):
        self.name = "%s->%s" % (host.name, target)
        self.proc = host.popen(
            ["python3", "-I", "-S", "-c", PINGER, target, str(interval)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = self.proc.stdout.readline().strip()
        assert line == "ready", "pinger %s: %s %s" % (
            self.name,
            line,
            self.proc.stderr.read(),
        )

    def stop(self):
        """{"interval", "sent": [(seq, time)], "replies": [seq]}; the
        unanswered requests at the end that were sent in the last second
        are left out, their replies may be on the way."""
        out, err = self.proc.communicate(timeout=30)
        assert self.proc.returncode == 0, "pinger %s: %s" % (self.name, err)
        res = json.loads(out)
        got = set(res["replies"])
        sent = res["sent"]
        end = sent[-1][1] - 1.0 if sent else 0
        while sent and sent[-1][0] not in got and sent[-1][1] > end:
            sent.pop()
        return res


def loss_window(res):
    """(seconds, requests) of the longest run of requests without a reply
    in a Pinger result, and the total number of requests and replies."""
    got = set(res["replies"])
    longest = run = 0
    for seq, _ in res["sent"]:
        run = 0 if seq in got else run + 1
        longest = max(longest, run)
    replied = sum(1 for seq, _ in res["sent"] if seq in got)
    return {
        "window": round(longest * res["interval"], 3),
        "lost": longest,
        "sent": len(res["sent"]),
        "replied": replied,
    }


class EchoCapture:
    """The echo requests to target that host dst receives on its port, from
    now until stop(): a request routed by a node carries the MAC of that
    node's SVI as source."""

    def __init__(self, tgen, dst, target):
        ECHO_CAPTURES[0] += 1
        self.node = tgen.gears[dst]
        self.path = os.path.join(
            tgen.logdir, "echo-%s-%d.pcap" % (dst, ECHO_CAPTURES[0])
        )
        self.proc = start_capture(
            self.node,
            "%s-eth0" % dst,
            self.path,
            "icmp[icmptype] == icmp-echo and dst %s" % target,
        )

    def stop(self):
        """[(source MAC, source address, ICMP id, ICMP sequence, time)] in
        the order received."""
        stop_capture(self.node, self.proc, self.path)
        out = []
        for pkt in rdpcap(self.path):
            ip = pkt.payload
            icmp = ip.payload
            out.append((pkt[Ether].src, ip.src, icmp.id, icmp.seq, float(pkt.time)))
        return out


def echo_duplicates(requests):
    "The (source address, id, sequence) that arrived more than once, with their MACs."
    seen = {}
    for mac, src, ident, seq, _ in requests:
        seen.setdefault((src, ident, seq), []).append(mac)
    return {k: v for k, v in seen.items() if len(v) > 1}


def echo_by_mac(requests):
    "{source MAC: count} of captured echo requests."
    out = {}
    for mac, _, _, _, _ in requests:
        out[mac] = out.get(mac, 0) + 1
    return out


# The node's link (protodown), FDB and tc filter notifications until stdin
# closes, then a JSON list of [time, kind, ...]:
# [t, "link", ifindex, proto_down], [t, "fdb", "new"|"del", ifindex, mac,
# vlan, ndm_flags, row, master, ndm_state, vni, destination],
# [t, "filter", "new"|"del", ifindex, handle, preference],
# [t, "addr", "new"|"del", ifindex, address, prefix length].
# An FDB row is "bridge" (a bridge's row: NDA_MASTER, ifindex its port) or
# "device" (a VXLAN device's own row: NTF_SELF without NDA_MASTER). master
# is NDA_MASTER or 0, vni NDA_SRC_VNI (else NDA_VNI) or 0, destination the
# remote address of NDA_DST, "nhid N" for NDA_NH_ID, or None.
NETLINK_WATCH = r"""
import json, select, socket, struct, sys, time

s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
s.bind((0, 0x1 | 0x4 | 0x8 | 0x10 | 0x100))


def attrs(b):
    out = {}
    while len(b) >= 4:
        ln, typ = struct.unpack("HH", b[:4])
        if ln < 4:
            break
        out[typ & 0x3FFF] = b[4:ln]
        b = b[(ln + 3) & ~3 :]
    return out


events, protodown = [], {}
print("ready", flush=True)
while True:
    r, _, _ = select.select([s, sys.stdin], [], [])
    if sys.stdin in r and not sys.stdin.readline():
        break
    if s not in r:
        continue
    try:
        data = s.recv(1 << 20)
    except OSError as e:
        events.append([time.monotonic(), "overrun", str(e)])
        continue
    t = time.monotonic()
    while len(data) >= 16:
        ln, typ = struct.unpack("IH", data[:6])
        msg = data[16:ln]
        if typ == 16 and len(msg) >= 16:
            idx = struct.unpack("i", msg[4:8])[0]
            a = attrs(msg[16:])
            if 39 in a and protodown.get(idx) != a[39][0]:
                protodown[idx] = a[39][0]
                events.append([t, "link", idx, a[39][0]])
        elif typ in (28, 29) and len(msg) >= 12 and msg[0] == 7:
            idx = struct.unpack("i", msg[4:8])[0]
            a = attrs(msg[12:])
            if 2 in a:
                mac = ":".join("%02x" % c for c in a[2])
                vlan = struct.unpack("H", a[5][:2])[0] if 5 in a else 0
                kind = "new" if typ == 28 else "del"
                master = struct.unpack("I", a[9][:4])[0] if 9 in a else 0
                row = "device" if msg[10] & 0x2 and not master else "bridge"
                state = struct.unpack("H", msg[8:10])[0]
                vni = a.get(11, a.get(7))
                vni = struct.unpack("I", vni[:4])[0] if vni else 0
                dst = None
                if 1 in a:
                    fam = socket.AF_INET if len(a[1]) == 4 else socket.AF_INET6
                    dst = socket.inet_ntop(fam, a[1])
                elif 13 in a:
                    dst = "nhid %d" % struct.unpack("I", a[13][:4])[0]
                events.append(
                    [t, "fdb", kind, idx, mac, vlan, msg[10], row, master, state, vni, dst]
                )
        elif typ in (20, 21) and len(msg) >= 8:
            fam, plen = msg[0], msg[1]
            idx = struct.unpack("i", msg[4:8])[0]
            a = attrs(msg[8:])
            raw = a.get(2, a.get(1))
            if raw is not None:
                ip = socket.inet_ntop(fam, raw)
                kind = "new" if typ == 20 else "del"
                events.append([t, "addr", kind, idx, ip, plen])
        elif typ in (44, 45) and len(msg) >= 20:
            idx, handle, _, info = struct.unpack("iIII", msg[4:20])
            kind = "new" if typ == 44 else "del"
            events.append([t, "filter", kind, idx, handle, info >> 16])
        data = data[(ln + 3) & ~3 :]
print(json.dumps(events))
"""


# ndm_state of a bridge's row that is local: frames to its MAC go up
NUD_PERMANENT = 0x80


class NetlinkWatch:
    """The protodown changes, FDB rows of bridges and VXLAN devices, tc
    filters and addresses the kernel of node reports, from now until
    stop()."""

    def __init__(self, node):
        self.node = node
        self.ifindex = {
            l["ifname"]: l["ifindex"]
            for l in json.loads(node.cmd_raises("ip -j link show"))
        }
        self.proc = node.popen(
            ["python3", "-I", "-S", "-c", NETLINK_WATCH],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = self.proc.stdout.readline().strip()
        assert line == "ready", "netlink watch on %s: %s %s" % (
            node.name,
            line,
            self.proc.stderr.read(),
        )

    def stop(self):
        out, err = self.proc.communicate(timeout=30)
        assert self.proc.returncode == 0, "netlink watch on %s: %s" % (
            self.node.name,
            err,
        )
        self.events = json.loads(out)
        return self.events

    def entry_in(self, ev, mac, vlan, bridge="bridge"):
        """For an event of the bridge's row of mac on vlan: whether frames to
        mac go up the bridge after it (a NEW of the row in local state, on
        any port: the bridge's own entry). A DEL of the row, or a NEW of it
        without local state, takes the entry out: the kernel replaces a row
        on another port without a DEL. None for any other event."""
        if (
            ev[1] != "fdb"
            or ev[7] != "bridge"
            or ev[8] != self.ifindex[bridge]
            or ev[4] != mac
            or ev[5] != vlan
        ):
            return None
        return ev[2] == "new" and bool(ev[9] & NUD_PERMANENT)

    def entry_out(self, mac, vlan, after=None):
        """The time of the first event that takes the bridge's own entry of
        mac on vlan out, after the time after; None if none."""
        for ev in self.events:
            if self.entry_in(ev, mac, vlan) is False and (
                after is None or ev[0] >= after
            ):
                return ev[0]
        return None

    def first(self, *match, after=None):
        """The time of the first event whose leading fields are match (names
        of devices given as such), after the time after; None if none."""
        want = [self.ifindex.get(m, m) if isinstance(m, str) else m for m in match]
        for ev in self.events:
            if ev[1 : 1 + len(want)] == want and (after is None or ev[0] >= after):
                return ev[0]
        return None


def host_speaks(host, leaf, vni, ip, mac, target):
    """host pings target from ip until a reply comes back, at most 5 pings
    that wait up to 1 s each, and leaf's zebra has ip as a local neighbor
    on mac. For a check of a neighbor leaf learned from host earlier: the
    forced neighbor GC can delete an
    unreferenced entry not updated for 5 s when an entry is created while
    the machine's table is above gc_thresh2
    (topotest.neigh_gc_stale_time). The reply shows that target got the
    request and answered ip, which updates a STALE entry and brings back
    one the kernel deleted. A ping without a reply fails: an entry from
    before would pass the check without host having spoken."""
    for _ in range(5):
        out = host.run("ping -c 1 -W 1 -I %s %s" % (ip, target))
        if " 0% packet loss" in out:
            break
    else:
        assert False, "%s: no reply from %s to 5 pings: %s" % (host.name, target, out)

    def learned():
        n = zebra_neigh(leaf, vni, ip)
        if not n or n.get("type") != "local" or n.get("mac") != mac:
            return "%s vni %d %s: %s, expected local %s" % (leaf.name, vni, ip, n, mac)
        return None

    expect(learned)


def mem_current(leaf, mtype, daemon="zebra"):
    "currentAllocations of an MTYPE of a daemon, 0 when never allocated."
    out = json.loads(leaf.vtysh_cmd("show memory %s json" % daemon))
    for groups in out.values():
        if not isinstance(groups, dict):
            continue
        for entries in groups.values():
            items = entries.values() if isinstance(entries, dict) else entries
            for m in items:
                if isinstance(m, dict) and m.get("name") == mtype:
                    return m.get("currentAllocations", 0)
    return 0


def check_mem(leaf, mtype, value, daemon="zebra"):
    got = mem_current(leaf, mtype, daemon)
    return (
        None
        if got == value
        else "%s %s: %d allocated, expected %d"
        % (
            leaf.name,
            mtype,
            got,
            value,
        )
    )


def check_vteps(tgen, vnis=(100, 200)):
    "Both leaves see the other as remote VTEP on every VNI."
    for lname, peer in (("leaf1", "leaf2"), ("leaf2", "leaf1")):
        r = evpn_verify_vni_remote_vteps(tgen.gears[lname], list(vnis), [LEAF_LO[peer]])
        if r is not None:
            return "%s: %s" % (lname, r)
    return None


def std_dataplane(leaf):
    base_dataplane(leaf)
    mode2_devices(leaf, 100)
    mode1_devices(leaf, 200)


def std_services(leaf):
    return services(vpls(100, irb_mode2(leaf, 100)), vpls(200, irb_mode1(200)))


def std_routes(leaf):
    "The IRB routes a leaf sends in the standard layout, per VNI."
    return {
        100: [(unique_mac(leaf, 100), unique_ip(leaf, 100)), (VMAC4, vip(100))],
        200: [(any_mac(200), vip(200))],
    }


def check_std(tgen, leaf, vnis=(100, 200), only_irb=False):
    """run_and_expect-compatible: the spine has exactly the standard IRB
    routes of leaf, all static. only_irb ignores routes of other MACs
    (learned hosts)."""
    spine = tgen.gears["spine"]
    routes = std_routes(leaf)
    macs = (unique_mac(leaf, 100), VMAC4, any_mac(200)) if only_irb else None
    for vni in vnis:
        r = check_type2(
            spine, tgen.gears[leaf], vni, routes[vni], exact=True, only_macs=macs
        )
        if r:
            return r
    return None


def host_mac(host):
    "The MAC of a host's interface, read over netlink."
    out = host.cmd_raises("ip -j link show dev %s-eth0" % host.name)
    return json.loads(out)[0]["address"]


def check_zebra_std(leaf):
    """Every set of the standard layout reads advertised (zebra has the
    configuration), and zebra has the IRB entries as local."""
    for vni, kind in ((100, "unique"), (100, "anycast"), (200, "anycast")):
        r = check_set_state(leaf, vni, "advertised", kind)
        if r:
            return r
    for vni, ip in ((100, unique_ip(leaf.name, 100)), (100, vip(100)), (200, vip(200))):
        n = zebra_neigh(leaf, vni, ip)
        if not n or n.get("type") != "local":
            return "%s vni %d %s: %s" % (leaf.name, vni, ip, n)
    return None


def check_bgp_up(tgen):
    "The spine's EVPN sessions to both leaves are established."
    out = tgen.gears["spine"].vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    peers = out.get("peers", {})
    for leaf in LEAVES:
        state = peers.get(LEAF_LO[leaf], {}).get("state")
        if state != "Established":
            return "spine: session to %s is %s" % (leaf, state)
    return None


#
# evpn-community-settings: the node, the domain dc and a bridge domain in it
#

LEVELS = ("global", "domain", "bridge-domain")


def setting_xpath(path, level, vni=None):
    """The xpath of evpn/<path> (e.g. arp-nd-community/send) at level:
    global (/services/evpn), domain (domain dc) or bridge-domain (bd<vni>
    in domain dc)."""
    if level == "global":
        return ROOT + "/evpn/" + path
    if level == "domain":
        return ROOT + "/domain[name='dc']/evpn/" + path
    assert level == "bridge-domain", level
    return VPLS.format(bd(vni)) + "/domain[name='dc']/evpn/" + path


def set_setting(leaf, path, value, level, vni=None):
    """Set evpn/<path> at level (see setting_xpath()) with a merge. None
    removes it, set or not: the edit itself must work."""
    if value is None:
        edit_ok(leaf, "remove", setting_xpath(path, level, vni))
        return
    node = value
    for part in reversed(path.split("/")):
        node = {part: node}
    if level == "global":
        data = {MODULE: {"evpn": node}}
    elif level == "domain":
        data = {MODULE: {"domain": [{"name": "dc", "evpn": node}]}}
    else:
        assert level == "bridge-domain", level
        data = vpls_merge(vni, {"domain": [{"name": "dc", "evpn": node}]})
    edit_ok(leaf, "merge", ROOT, data)


def set_levels(leaf, path, values, vni=100):
    """values: {level: value or None} of evpn/<path>, each level set or
    removed in its own commit, the most specific last."""
    for level in LEVELS:
        if level in values:
            set_setting(leaf, path, values[level], level, vni)


def effective(values, levels=LEVELS, default=None):
    """The value in use and its origin, the most specific level that sets
    it, else (default, "default")."""
    for level in reversed(levels):
        if values.get(level) is not None:
            return values[level], level
    return default, "default"


def bd_evpn_oper(leaf, vni):
    """vpls/domain[dc]/evpn of bridge domain bd<vni> with its
    operational leaves, parsed strictly: get-data must answer JSON."""
    out = leaf.vtysh_cmd(
        "show mgmt get-data %s with-config json"
        % VPLS.format(bd(vni)).replace("'", '"')
    )
    data = json.loads(out)
    for v in data.get(MODULE, {}).get("vpls", []):
        for dom in v.get("domain", []):
            if dom.get("name") == "dc":
                return dom.get("evpn", {})
    return {}


def check_oper_setting(leaf, vni, container, oper, value, origin_leaf, origin):
    """evpn/<container>/<oper> of bd<vni> is value and <origin_leaf> is
    origin."""
    c = bd_evpn_oper(leaf, vni).get(container, {})
    if c.get(oper) != value or c.get(origin_leaf) != origin:
        return "%s %s %s: %s %s, %s %s, expected %s from %s" % (
            leaf.name,
            bd(vni),
            container,
            oper,
            c.get(oper),
            origin_leaf,
            c.get(origin_leaf),
            value,
            origin,
        )
    return None
