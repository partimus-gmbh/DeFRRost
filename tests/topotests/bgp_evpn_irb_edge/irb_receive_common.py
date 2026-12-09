#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Topology, fixtures and helpers of the test_irb_receive_*.py modules.

The receive side of the IRB sets: what a leaf does with a peer's route for
one of its own MACs or IRB addresses.

bgpd keeps every such route (a route reflector, an RIB dump or zebra's
classification need it), zebra decides what it means: a peer's anycast
route serves the same set and installs nothing, a route for a unique MAC
or a device MAC of the leaf is a conflict and installs nothing, a route
for an IRB address with another MAC never moves the address.

Standard layout: bridge domain 100 in mode 2 (unique on the SVI, anycast on
macvlan gw100), bridge domain 200 in mode 1 (anycast only, on the SVI). h1
sits behind leaf1 in VLAN 100, h2 behind leaf2 in VLAN 200.

Hand-built routes come from ExaBGP 6 (/opt/exabgp6, lib/exabgp6_evpn.py)
in the spine's namespace with address 10.20.1.9, an iBGP neighbor of leaf2
only: an independent implementation encodes what FRR never sends. A test
makes t10 an EVPN VRF (L3VNI 4000) on leaf2 for the router MAC check of
the VRF import.

A refused route is parked: when the device, MAC or address it collides
with goes away, it installs, and an installed route that collides later
leaves the kernel.
"""

import json
import os
import signal
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import exabgp6_peer, topotest
from lib.topogen import get_topogen

from irb_edge_common import (
    ip_vrf,
    set_dad,
    bgp_merge,
    classic_bgpd,
    config,
    HOSTS,
    LEAF_LO,
    ROOT,
    base_dataplane,
    check_std,
    check_type2,
    check_vteps,
    edit_ok,
    keep_bgp,
    expect,
    host_mac,
    host_ports,
    holds,
    mode1_devices,
    access_port,
    irb_mode2,
    VMAC6,
    add_macvlan,
    add_svi,
    mode2_devices,
    start,
    std_services,
    stop_checked,
    unique_ip6,
    vip,
    MODULE,
    VPLS,
    bd,
    services,
    set_setting,
    vni_map,
    vpls,
    zebra_mac,
    zebra_neigh,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

EXABGP6 = "/opt/exabgp6/bin/python"
LAUNCHER = os.path.join(CWD, "../lib/exabgp6_evpn.py")
INJ_IP = "10.20.1.9"
INJ_RD = INJ_IP + ":%d"

# the address a test adds to leaf2's unique set: h1's own address
H1_IP = HOSTS["h1"]["ip"]

injector = {}


def dataplane(leaf):
    base_dataplane(leaf)
    mode2_devices(leaf, 100)
    mode1_devices(leaf, 200)
    host_ports(leaf)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not os.path.exists(EXABGP6):
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = start(mod, dataplane)
    tgen.gears["spine"].cmd_raises("ip addr add %s/24 dev spine-eth0" % INJ_IP)


def teardown_module(_mod):
    stop_injector()
    stop_checked(get_topogen())


def setup_module_l3vni(mod):
    """setup_module(), and t10 is an EVPN VRF on leaf2 (l3vni()): the state
    that test_router_mac_of_local_interface_not_imported leaves and the
    tests after it start from. A module of such tests uses this as its
    setup_module."""
    setup_module(mod)
    l3vni(get_topogen().gears["leaf2"])


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# the injector: ExaBGP 6
#

# The injector session's hold time, both ends: the malformed-route tests
# count the session's connections, a stall of the runner must not add one
# (lib/exabgp6_peer.py).
INJ_HOLD = exabgp6_peer.HOLD

EXABGP6_CONF = """neighbor 10.20.1.2 {
	router-id %s;
	local-address %s;
	local-as 65000;
	peer-as 65000;
	hold-time %d;
	family {
		l2vpn evpn;
	}
}
""" % (
    INJ_IP,
    INJ_IP,
    INJ_HOLD,
)

# root in the namespace, no command line socket, no listener: bgpd of the
# spine has port 179
EXABGP6_ENV = [
    "exabgp_daemon_user=root",
    "exabgp_daemon_drop=false",
    "exabgp_api_cli=false",
    "exabgp_tcp_bind=",
]


def route(mac, ip=None, vni=100, static=True, seq=0, default_gateway=False, rd=None):
    r = {
        "rd": rd or INJ_RD % vni,
        "mac": mac,
        "vni": vni,
        "rt": "65000:%d" % vni,
        "static": static,
        "seq": seq,
        "default_gateway": default_gateway,
        "nexthop": INJ_IP,
    }
    if ip:
        r["ip"] = ip
    return r


def route5(prefix, rmac, vni=4000):
    return {
        "type": 5,
        "rd": INJ_RD % vni,
        "prefix": prefix,
        "vni": vni,
        "rt": "65000:%d" % vni,
        "rmac": rmac,
        "nexthop": INJ_IP,
    }


def stop_injector():
    proc = injector.pop("proc", None)
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        # ExaBGP may lose SIGTERM in its own signal handler
        proc.kill()
        proc.wait()


def check_injected(leaf2, count):
    "leaf2 accepted count routes from the injector."
    out = leaf2.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    peer = out.get("peers", {}).get(INJ_IP, {})
    if peer.get("state") != "Established":
        return "leaf2: injector session is %s" % peer.get("state")
    if peer.get("pfxRcd") != count:
        return "leaf2 accepted %s of %d injected routes" % (peer.get("pfxRcd"), count)
    return None


def check_injected_gone(leaf2):
    "leaf2 holds no route of an injector any more."
    out = leaf2.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    peer = out.get("peers", {}).get(INJ_IP, {})
    if peer.get("state") == "Established" and peer.get("pfxRcd"):
        return "leaf2 still has %s injected routes" % peer.get("pfxRcd")
    return None


def injector_peer(leaf2):
    """The injector as iBGP neighbor of leaf2, configured again each time: a
    classic bgpd restarted from frr.conf has lost it."""
    if not classic_bgpd():
        bgp_merge(
            leaf2,
            {
                "neighbor": [
                    {
                        "address": INJ_IP,
                        "remote-as": 65000,
                        "transport": {"passive-mode": True},
                        "timers": {
                            "keepalive": exabgp6_peer.KEEPALIVE,
                            "holdtime": INJ_HOLD,
                        },
                        "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
                    }
                ]
            },
        )
        return
    config(
        leaf2,
        "\n".join(
            [
                "configure terminal",
                "router bgp 65000",
                " neighbor %s remote-as 65000" % INJ_IP,
                " neighbor %s passive" % INJ_IP,
                " neighbor %s timers %d %d"
                % (INJ_IP, exabgp6_peer.KEEPALIVE, INJ_HOLD),
                " address-family l2vpn evpn",
                "  neighbor %s activate" % INJ_IP,
            ]
        ),
    )


def start_injector(tgen, routes, conf):
    "Start ExaBGP with routes and the configuration conf."
    conf_path = os.path.join(tgen.logdir, "exabgp6.conf")
    with open(conf_path, "w") as f:
        f.write(conf)
    path = os.path.join(tgen.logdir, "inject-routes.json")
    with open(path, "w") as f:
        json.dump(routes, f)
    log = open(os.path.join(tgen.logdir, "exabgp6.log"), "a")
    injector["proc"] = tgen.gears["spine"].popen(
        ["env"] + EXABGP6_ENV + [EXABGP6, LAUNCHER, conf_path, path],
        stdout=log,
        stderr=log,
    )


def inject(tgen, routes, conf=EXABGP6_CONF):
    """(Re)start ExaBGP with routes and the configuration conf, wait until
    leaf2 accepted all of the routes. Stopping the old one withdraws its
    routes."""
    stop_injector()
    leaf2 = tgen.gears["leaf2"]
    injector_peer(leaf2)
    expect(check_injected_gone, leaf2, count=30)
    start_injector(tgen, routes, conf)
    expect(check_injected, leaf2, len(routes), count=60)


def check_injected_paths(leaf2, rd, want):
    """leaf2 has the injected routes of want (prefix substrings) under rd,
    each with the static flag as want says."""
    out = leaf2.vtysh_cmd("show bgp l2vpn evpn route rd %s json" % rd, isjson=True)
    table = out.get(rd, out)
    for key, static in want.items():
        found = [r for p, r in table.items() if isinstance(r, dict) and key in p]
        if not found:
            return "leaf2: %s missing under %s" % (key, rd)
        text = json.dumps(found[0])
        if ("sticky MAC" in text) != static:
            return "leaf2: %s static is %s, expected %s" % (key, not static, static)
    return None


def reload_injector(tgen, routes):
    """Replace the routes in place: ExaBGP's configuration reload (SIGUSR1)
    announces the changed routes again on the same session and withdraws
    the removed ones. Returns once the injector has read them
    (<routes.json>.loaded, exabgp6_evpn.py): a check after it waits for
    leaf2, never for a reload the injector did not take."""
    path = os.path.join(tgen.logdir, "inject-routes.json")
    text = json.dumps(routes)
    with open(path, "w") as f:
        f.write(text)
    loaded = path + ".loaded"
    if os.path.exists(loaded):
        os.unlink(loaded)
    injector["proc"].send_signal(signal.SIGUSR1)

    def taken():
        try:
            with open(loaded) as f:
                if f.read() == text:
                    return None
        except FileNotFoundError:
            pass
        return "the injector has not taken the routes of the reload"

    expect(taken)


#
# checks
#


def check_mac_local(leaf, vni, mac, irb=True):
    "zebra has mac as local entry (an IRB one when irb)."
    m = zebra_mac(leaf, vni, mac)
    if not m or m.get("type") != "local":
        return "%s vni %d %s: %s, expected local" % (leaf.name, vni, mac, m)
    if irb and not m.get("irb"):
        return "%s vni %d %s: not an IRB MAC: %s" % (leaf.name, vni, mac, m)
    return None


def check_mac_not_remote(leaf, vni, mac):
    m = zebra_mac(leaf, vni, mac)
    if m and m.get("type") == "remote":
        return "%s vni %d %s installed as remote: %s" % (leaf.name, vni, mac, m)
    return None


def check_neigh(leaf, vni, ip, kind, mac=None):
    n = zebra_neigh(leaf, vni, ip)
    if kind is None:
        return None if not n else "%s vni %d %s: %s" % (leaf.name, vni, ip, n)
    if not n or n.get("type") != kind:
        return "%s vni %d %s: %s, expected %s" % (leaf.name, vni, ip, n, kind)
    if mac and n.get("mac") != mac:
        return "%s vni %d %s: MAC %s, expected %s" % (
            leaf.name,
            vni,
            ip,
            n.get("mac"),
            mac,
        )
    return None


def fdb_is_remote(e):
    """A remote install: zebra adds it extern_learn or sticky. The bridge's
    local entries are permanent without those flags, also the one of
    vxlan0's own MAC, which may be the bridge's MAC."""
    flags = e.get("flags", [])
    return (
        "extern_learn" in flags
        or "sticky" in flags
        or "permanent" not in e.get("state", "")
    )


def check_fdb_not_on_vxlan(leaf, mac, vid):
    "No remote FDB entry of mac on vid points to the VXLAN port."
    out = leaf.cmd_raises("bridge -j fdb show br bridge")
    for e in json.loads(out or "[]"):
        if (
            e.get("mac") == mac
            and e.get("vlan") == vid
            and e.get("ifname") == "vxlan0"
            and fdb_is_remote(e)
        ):
            return "%s: %s vlan %d moved to vxlan0: %s" % (leaf.name, mac, vid, e)
    return None


def check_fdb_remote(leaf, mac, vid, static):
    "The FDB entry of mac on vid points to vxlan0, static (sticky) or not."
    out = leaf.cmd_raises("bridge -j fdb show br bridge")
    for e in json.loads(out or "[]"):
        if e.get("mac") == mac and e.get("vlan") == vid and e.get("ifname") == "vxlan0":
            is_static = "sticky" in e.get("flags", []) or "static" in e.get("state", "")
            if is_static == static:
                return None
            return "%s: %s vlan %d static %s, expected %s: %s" % (
                leaf.name,
                mac,
                vid,
                is_static,
                static,
                e,
            )
    return "%s: no FDB entry %s vlan %d on vxlan0" % (leaf.name, mac, vid)


def check_fdb_local(leaf, mac, vid):
    """The bridge still has its local FDB entry of mac on vid. The kernel
    keeps one entry per MAC and VLAN, on the bridge or on a port with that
    MAC (vxlan0 included), whichever came first."""
    out = leaf.cmd_raises("bridge -j fdb show br bridge")
    for e in json.loads(out or "[]"):
        if e.get("mac") == mac and e.get("vlan") == vid:
            if not fdb_is_remote(e):
                return None
            return "%s: FDB entry %s vlan %d is not local: %s" % (
                leaf.name,
                mac,
                vid,
                e,
            )
    return "%s: no FDB entry %s vlan %d" % (leaf.name, mac, vid)


def link_mac(node, dev):
    out = node.cmd_raises("ip -j link show dev %s" % dev)
    return json.loads(out)[0]["address"]


def check_vrf_route(leaf, prefix, present=True):
    "prefix is (or is not) in the BGP table of VRF t10."
    out = leaf.vtysh_cmd("show bgp vrf t10 ipv4 unicast json", isjson=True)
    have = prefix in out.get("routes", {})
    if have == present:
        return None
    return "%s vrf t10: %s %s" % (leaf.name, prefix, "missing" if present else "there")


def l3vni(leaf, vni=4000):
    "Make VRF t10 an EVPN VRF with L3VNI vni."
    vni_map(leaf, vni)
    leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % vni)
    add_svi(leaf, vni, "02:be:ef:00:%02x:a0" % (2 if leaf.name == "leaf2" else 1))
    if not classic_bgpd():
        ip_vrf(leaf, vni)
        return
    config(
        leaf,
        "\n".join(
            [
                "configure terminal",
                "vrf t10",
                " vni %d" % vni,
                "exit-vrf",
                "router bgp 65000 vrf t10",
                " address-family l2vpn evpn",
                " exit-address-family",
            ]
        ),
    )


#
# tests
#


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP and advertise the standard sets."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))
    for name in ("leaf1", "leaf2"):
        expect(check_std, tgen, name, only_irb=True)


#
# operational state and the Default Gateway knob
#


def vpls_oper(leaf, vni):
    "The bridge domain of vni as get-data shows it, {} if absent."
    out = leaf.vtysh_cmd(
        "show mgmt get-data %s json" % VPLS.format(bd(vni)).replace("'", '"')
    )
    try:
        data = json.loads(out)
    except ValueError:
        return {}
    for l3vpn in data.get(MODULE, {}).get("l3vpn", []):
        for v in l3vpn.get("vpls", []):
            return v
    return {}


def anycast_peers(leaf, vni, name="gw"):
    irb = vpls_oper(leaf, vni).get("irb", {})
    for a in irb.get("anycast", []):
        if a.get("name") == name:
            return {p["vtep"]: p for p in a.get("peer", [])}
    return {}


def check_peer(
    leaf, vni, vtep, static=True, extra=(), missing=(), other_macs=(), present=True
):
    peers = anycast_peers(leaf, vni)
    if not present:
        return (
            None
            if vtep not in peers
            else "%s bd%d: peer %s listed: %s"
            % (
                leaf.name,
                vni,
                vtep,
                peers[vtep],
            )
        )
    p = peers.get(vtep)
    want = {"vtep": vtep}
    if static is not None:
        want["static"] = static
    if extra:
        want["extra-address"] = sorted(extra)
    if missing:
        want["missing-address"] = sorted(missing)
    if other_macs:
        want["other-mac"] = sorted(other_macs)
    got = None
    if p is not None:
        got = dict(p)
        for k in ("extra-address", "missing-address", "other-mac"):
            if k in got:
                got[k] = sorted(got[k])
    if got != want:
        return "%s bd%d: peer %s is %s, expected %s" % (leaf.name, vni, vtep, got, want)
    return None


def receive_state(leaf, vni):
    for dom in vpls_oper(leaf, vni).get("domain", []):
        if dom.get("name") == "dc":
            return dom.get("evpn", {}).get("receive-state", {})
    return {}


def check_refused(leaf, vni, counter, minimum=1, last=None):
    state = receive_state(leaf, vni)
    if state.get(counter, 0) < minimum:
        return "%s bd%d: %s is %s: %s" % (
            leaf.name,
            vni,
            counter,
            state.get(counter),
            state,
        )
    if last:
        got = state.get("last", {})
        for k, v in last.items():
            if got.get(k) != v:
                return "%s bd%d: last %s is %s, expected %s: %s" % (
                    leaf.name,
                    vni,
                    k,
                    got.get(k),
                    v,
                    got,
                )
    return None


def set_default_gateway_community(leaf, value, vni=None, level=None):
    """Set evpn/default-gateway-community/receive of the domain, or of
    bridge domain bd<vni>, or at level (global). None takes it away, set
    or not."""
    if level is None:
        level = "domain" if vni is None else "bridge-domain"
    set_setting(leaf, "default-gateway-community/receive", value, level, vni)


# (global, domain, bridge domain) states of
# evpn/default-gateway-community/receive, in an order that turns the
# effective value on and off at every level and has each value at each
DG_STATES = [
    (None, None, None),
    ("as-static", None, None),
    ("as-static", "ignore", None),
    ("ignore", "as-static", None),
    ("ignore", "as-static", "ignore"),
    ("as-static", "as-static", "as-static"),
    (None, "ignore", "as-static"),
    ("as-static", None, "ignore"),
    (None, None, "as-static"),
    ("ignore", "ignore", "ignore"),
    (None, None, None),
]


#
# refused routes over time: parked and installed when the owner changes
#


def check_neigh_kernel(leaf, dev, ip, present):
    out = leaf.cmd_raises("ip -j neigh show dev %s" % dev)
    have = [n for n in json.loads(out or "[]") if n.get("dst") == ip]
    if bool(have) == present:
        return None
    return "%s %s: neighbor %s %s" % (leaf.name, dev, ip, have or "missing")


def check_remote_mac(leaf, vni, mac, present):
    m = zebra_mac(leaf, vni, mac)
    if bool(m and m.get("type") == "remote") == present:
        return None
    return "%s vni %d %s: %s, expected %s" % (
        leaf.name,
        vni,
        mac,
        m,
        "remote" if present else "not remote",
    )


#
# the binding BGP selected, across ownership changes
#


def check_neigh_kernel_mac(leaf, dev, ip, mac):
    "The kernel's neighbor entry of ip on dev has mac."
    out = leaf.cmd_raises("ip -j neigh show dev %s" % dev)
    have = [n.get("lladdr") for n in json.loads(out or "[]") if n.get("dst") == ip]
    if have == [mac]:
        return None
    return "%s %s: neighbor %s has %s, expected %s" % (leaf.name, dev, ip, have, mac)


#
# Ethernet segments: leaf1's ES 2 is remote for leaf2, leaf2's ES 1 local
#

ESI = {
    1: "03:44:38:39:ff:ff:01:00:00:01",
    2: "03:44:38:39:ff:ff:02:00:00:02",
}


def es_bond(leaf, n):
    """esbond on a veth whose peer is up, an access port of VLAN 100 and
    ES n (type 3 ESI from es-sys-mac 44:38:39:ff:ff:0n)."""
    leaf.cmd_raises("ip link add esv type veth peer name esp")
    leaf.cmd_raises("ip link add esbond type bond mode active-backup miimon 100")
    leaf.cmd_raises("ip link set esv master esbond")
    leaf.cmd_raises("ip link set esp up")
    access_port(leaf, "esbond", 100)
    config(
        leaf,
        "configure terminal\nevpn mh startup-delay 0\ninterface esbond\n"
        " evpn mh es-id %d\n evpn mh es-sys-mac 44:38:39:ff:ff:%02x" % (n, n),
    )


def check_es(leaf, n, local):
    "zebra has ES n, local and ready or remote with leaf1 as VTEP."
    out = leaf.vtysh_cmd("show evpn es %s json" % ESI[n], isjson=True)
    if not out:
        return "%s: no ES %d" % (leaf.name, n)
    flags = out.get("flags", [])
    if local and "local" not in flags:
        return "%s: ES %d not local: %s" % (leaf.name, n, out)
    if local and "readyForBgp" not in flags:
        return "%s: ES %d not ready: %s" % (leaf.name, n, out)
    if not local:
        vteps = [v.get("vtep") for v in out.get("vteps", [])]
        if LEAF_LO["leaf1"] not in vteps:
            return "%s: ES %d VTEPs %s" % (leaf.name, n, vteps)
    return None


def short_sync_hold(leaf):
    """A sync entry the peer no longer backs is held 1 s, not 18 minutes.
    zebra's own configuration: set again by each test, a zebra restart in
    between drops it."""
    config(leaf, "configure terminal\nevpn mh mac-holdtime 1\nevpn mh neigh-holdtime 1")


def ensure_es(tgen):
    """The ESes of es_bond(), made once per topology: the leaves' own
    devices say whether they exist, a flag of the module would outlive the
    topology when a worker runs the next module."""
    if tgen.gears["leaf2"].run("ip link show esbond 2>/dev/null"):
        return
    es_bond(tgen.gears["leaf1"], 2)
    es_bond(tgen.gears["leaf2"], 1)
    expect(check_es, tgen.gears["leaf1"], 2, True, count=60)
    expect(check_es, tgen.gears["leaf2"], 1, True, count=60)
    expect(check_es, tgen.gears["leaf2"], 2, False, count=60)


def fdb_nhid(leaf, mac):
    """The nexthop group of mac on vxlan0, None without: the kernel keeps
    it on the device's own entry, which has no VLAN."""
    out = leaf.cmd_raises("bridge -j fdb show dev vxlan0")
    for e in json.loads(out or "[]"):
        if e.get("mac") == mac and e.get("nhid"):
            return e["nhid"]
    return None


DAD_BGP = "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"


def dad_freeze_value(freeze):
    "A freeze of the classic command as frr-services has it."
    return freeze if freeze in (None, "permanent") else int(freeze)


# the address h2 moves a MAC with when the test's own address must stay unknown
MOVER = "10.0.200.250"


def frozen_peer(leaf2, mac, addr):
    """zebra holds the peer's MAC and its binding of addr as duplicates:
    remote, flagged duplicate."""
    m = zebra_mac(leaf2, 200, mac) or {}
    n = zebra_neigh(leaf2, 200, addr) or {}
    if m.get("type") != "remote" or not m.get("isDuplicate"):
        return "leaf2 vni 200 %s: %s, expected remote duplicate" % (mac, m)
    if n.get("type") != "remote" or n.get("mac") != mac or not n.get("isDuplicate"):
        return "leaf2 vni 200 %s: %s, expected the peer's, duplicate" % (addr, n)
    return None


def peer_installed(leaf2, mac, addr, present):
    """The kernel has the peer's MAC on vxlan0 and its binding of addr on
    vlan200 as zebra installs them (NOARP), or neither."""
    fdb = json.loads(leaf2.cmd_raises("bridge -j fdb show br bridge") or "[]")
    on_vxlan = [
        e
        for e in fdb
        if e.get("mac") == mac and e.get("vlan") == 200 and e.get("ifname") == "vxlan0"
    ]
    neigh = json.loads(leaf2.cmd_raises("ip -j neigh show dev vlan200") or "[]")
    bound = [
        n
        for n in neigh
        if n.get("dst") == addr
        and n.get("lladdr") == mac
        and "NOARP" in n.get("state", [])
    ]
    have = (bool(on_vxlan), bool(bound))
    if have == (present, present):
        return None
    return "leaf2 %s on vxlan0 %s, %s bound %s, expected %s" % (
        mac,
        on_vxlan,
        addr,
        bound,
        present,
    )


def check_dad_policy(leaf, freeze):
    """zebra's duplicate address detection is on with this freeze: None
    (warn only), "permanent" or the seconds until recovery."""
    e = leaf.vtysh_cmd("show evpn json", isjson=True)
    seconds = 0 if freeze in (None, "permanent") else int(freeze)
    if (
        not e.get("isDuplicateAddrDetection")
        or e.get("isDetectionFreeze") != (freeze is not None)
        or (freeze is not None and e.get("detectionFreezeTime") != seconds)
    ):
        return "%s duplicate address detection: %s, expected freeze %s" % (
            leaf.name,
            {k: v for k, v in e.items() if "etection" in k},
            freeze,
        )
    return None


def dad_freeze(leaf, freeze, old=None):
    """Set the freeze of duplicate address detection, None: take the freeze
    old away (warn only). Back once zebra has the policy."""
    if not classic_bgpd():
        set_dad(leaf, {"freeze": dad_freeze_value(freeze)})
    elif freeze is None:
        config(leaf, DAD_BGP + "no dup-addr-detection freeze %s\n" % old)
    else:
        config(leaf, DAD_BGP + "dup-addr-detection freeze %s\n" % freeze)
    expect(check_dad_policy, leaf, freeze)


def local_duplicate_neigh(leaf2, mac, addr):
    "zebra holds h2's own binding of addr to mac, local, as a duplicate."
    n = zebra_neigh(leaf2, 200, addr) or {}
    if n.get("type") != "local" or n.get("mac") != mac or not n.get("isDuplicate"):
        return "leaf2 vni 200 %s: %s, expected local, duplicate" % (addr, n)
    return None


def freeze_peer_binding(tgen, mac, addr, freeze, bind="peer"):
    """Duplicate address detection with freeze (dup-addr-detection freeze
    <freeze>, max-moves 4): mac moves between h2 and the peer until
    frozen as the peer's (the last move is the peer's MAC-only route).
    What becomes of addr, by bind:
    "peer": the peer's MAC/IP route binds addr to the MAC, a remote
    neighbor that inherits the freeze.
    "host": h2 used addr with the MAC all along, leaf2 advertised it: it
    stays leaf2's own neighbor, a duplicate with the MAC.
    "late": h2 moved the MAC with MOVER, and leaf2's kernel learns addr on
    the MAC only once the MAC is frozen: leaf2's own neighbor, never
    advertised, a duplicate with the MAC.
    Returns the routes the injector has."""
    leaf2, h2 = tgen.gears["leaf2"], tgen.gears["h2"]
    orig = host_mac(h2)
    src = MOVER if bind == "late" else addr

    def host_sends():
        h2.run("ip link set h2-eth0 address %s" % mac)
        h2.run("ip addr add %s/24 dev h2-eth0" % src)
        h2.run("ping -c 1 -W 1 -I %s %s" % (src, vip(200)))
        h2.run("ip addr del %s/24 dev h2-eth0" % src)
        h2.run("ip link set h2-eth0 address %s" % orig)

    def mac_frozen():
        m = zebra_mac(leaf2, 200, mac) or {}
        if m.get("type") != "remote" or not m.get("isDuplicate"):
            return "leaf2 vni 200 %s: %s, expected remote duplicate" % (mac, m)
        return None

    if classic_bgpd():
        config(
            leaf2,
            DAD_BGP
            + "dup-addr-detection\n"
            + "dup-addr-detection max-moves 4 time 60\n"
            + "dup-addr-detection freeze %s\n" % freeze,
        )
    else:
        set_dad(
            leaf2,
            {
                "detect": "enable",
                "max-moves": 4,
                "detection-time": 60,
                "freeze": dad_freeze_value(freeze),
            },
        )
    expect(check_dad_policy, leaf2, freeze)
    # h2 has the MAC, the peer takes it, ... until frozen as the peer's
    stop_injector()
    seq = 0
    for move in range(6):
        host_sends()
        expect(check_mac_local, leaf2, 200, mac, irb=False)
        if bind == "host" and move == 0:
            expect(leaf2_sends, tgen, mac, [(mac, addr)], True)
        # newer than h2's, whatever sequence the module left the MAC with
        local = (zebra_mac(leaf2, 200, mac) or {}).get("localSequence", 0)
        seq = max(seq, local) + 5
        routes_now = [route(mac, vni=200, static=False, seq=seq)]
        if "proc" not in injector:
            inject(tgen, routes_now)
        else:
            reload_injector(tgen, routes_now)
        expect(check_remote_mac, leaf2, 200, mac, True)
        if mac_frozen() is None:
            break
    expect(mac_frozen)
    if bind == "host":
        expect(local_duplicate_neigh, leaf2, mac, addr)
        return routes_now
    if bind == "late":
        leaf2.cmd_raises(
            "ip neigh replace %s lladdr %s dev vlan200 nud stale" % (addr, mac)
        )
        expect(local_duplicate_neigh, leaf2, mac, addr)
        return routes_now
    routes_now.append(route(mac, addr, vni=200, static=False, seq=seq))
    reload_injector(tgen, routes_now)
    expect(frozen_peer, leaf2, mac, addr)
    # The kernel still has h2's binding, the frozen one is not installed
    # over it: it goes, or its ageing would give the address back to h2.
    leaf2.run("ip neigh del %s dev vlan200" % addr)
    expect(check_neigh_kernel, leaf2, "vlan200", addr, False)
    expect(frozen_peer, leaf2, mac, addr)
    return routes_now


def unfreeze_peer_binding(tgen, mac, addr, freeze):
    """Undo freeze_peer_binding(): freeze is the freeze the test left
    configured, None for none."""
    leaf2, h2 = tgen.gears["leaf2"], tgen.gears["h2"]
    stop_injector()
    if classic_bgpd():
        config(
            leaf2,
            DAD_BGP
            + ("no dup-addr-detection freeze %s\n" % freeze if freeze else "")
            + "no dup-addr-detection max-moves 4 time 60\n",
        )
    else:
        set_dad(leaf2, {"freeze": None, "max-moves": None, "detection-time": None})
    for a in (addr, MOVER):
        leaf2.run("ip neigh del %s dev vlan200" % a)
    h2.run("ip neigh flush all")
    expect(check_std, tgen, "leaf2", only_irb=True, count=60)


def clear_duplicate_mac(leaf2, mac, vni=200):
    out = leaf2.vtysh_cmd("clear evpn dup-addr vni %d mac %s" % (vni, mac))
    assert "%" not in out, out


def leaf2_sends(tgen, mac, keys, present, vni=200):
    "The spine has leaf2's routes keys ((mac, ip or None)) of mac, or none of them."
    leaf2, spine = tgen.gears["leaf2"], tgen.gears["spine"]
    if present:
        return check_type2(
            spine, leaf2, vni, present=keys, static=False, only_macs=[mac]
        )
    return check_type2(spine, leaf2, vni, absent=keys, only_macs=[mac])


def stays_withdrawn(tgen, mac, keys, seconds, vni=200):
    "leaf2 sends none of keys for seconds: a route would show up at the spine."
    holds(leaf2_sends, tgen, mac, keys, False, vni, seconds=seconds)


def check_sync_mac(leaf, vni, mac, present):
    """mac is an entry of leaf2's ES that the peer's route keeps active
    (zebra keeps it for a hold time once the peer's route goes)."""
    m = zebra_mac(leaf, vni, mac)
    have = bool(m and m.get("peerActive") and m.get("esi") == ESI[1])
    if have == present:
        return None
    return "%s vni %d %s: %s, expected %s" % (
        leaf.name,
        vni,
        mac,
        m,
        "a sync entry" if present else "none",
    )


def svi_macs(leaf, dev, ip):
    "The MACs the kernel resolves ip to on dev."
    out = leaf.cmd_raises("ip -j neigh show dev %s" % dev)
    return [e.get("lladdr") for e in json.loads(out or "[]") if e.get("dst") == ip]


def port_has_mac(leaf, port, mac):
    "The bridge has an FDB entry of mac on port."
    out = leaf.cmd_raises("bridge -j fdb show dev %s" % port)
    return any(e.get("mac") == mac for e in json.loads(out or "[]"))


def v6_set(leaf, addr):
    """An IPv6 anycast set on VNI 100 with the IPv6 anycast MAC on macvlan
    gw100v6, address addr (IPv6 anycast needs a unique IPv6 address)."""
    add_macvlan(leaf, "gw100v6", "vlan100", VMAC6)
    leaf.cmd_raises("ip addr add %s/128 dev gw100v6 nodad" % addr)
    uip6 = unique_ip6(leaf.name, 100)
    leaf.cmd_raises("ip addr add %s/64 dev vlan100 nodad" % uip6)
    irb = irb_mode2(leaf.name, 100, ipv6={"address": [addr]})
    irb["unique"]["ipv6"] = {"address": [uip6 + "/64"]}
    edit_ok(leaf, "merge", ROOT, services(vpls(100, irb)))


def v6_set_gone(leaf):
    "The standard layout again, without the IPv6 set of v6_set()."
    edit_ok(leaf, "replace", ROOT, keep_bgp(leaf, std_services(leaf.name)))
    leaf.run("ip link del gw100v6")
    leaf.run("ip addr del %s/64 dev vlan100" % unique_ip6(leaf.name, 100))


def check_mac_is_gateway(leaf, mac, vni=100):
    "zebra has mac as the set's local IRB MAC, with no host's or peer's state."
    m = zebra_mac(leaf, vni, mac) or {}
    if m.get("type") != "local" or not m.get("irb"):
        return "%s vni %d %s: %s, expected the set's" % (leaf.name, vni, mac, m)
    kept = [k for k in ("localInactive", "peerActive", "peerProxy", "esi") if m.get(k)]
    if kept:
        return "%s vni %d %s kept the peer's state %s: %s" % (
            leaf.name,
            vni,
            mac,
            kept,
            m,
        )
    return None


VTEP_B = "10.20.1.98"


def check_mac_vtep(leaf, vni, mac, vtep):
    """zebra has mac as remote entry towards vtep, and vxlan0's FDB has it
    there too (vtep None: neither has it)."""
    m = zebra_mac(leaf, vni, mac) or {}
    have = m.get("remoteVtep") if m.get("type") == "remote" else None
    if have != vtep:
        return "%s vni %d %s: zebra has %s, expected %s" % (
            leaf.name,
            vni,
            mac,
            m,
            vtep,
        )
    out = leaf.cmd_raises("bridge -j fdb show dev vxlan0")
    dsts = [
        e["dst"]
        for e in json.loads(out or "[]")
        if e.get("mac") == mac and e.get("dst")
    ]
    if dsts != ([vtep] if vtep else []):
        return "%s vxlan0 %s: dst %s, expected %s" % (leaf.name, mac, dsts, vtep)
    return None


def check_neigh_vtep(leaf, vni, ip, mac, vtep):
    """zebra has ip bound to mac towards vtep, and the SVI's neighbor table
    has ip with mac (mac None: neither has ip)."""
    n = zebra_neigh(leaf, vni, ip) or {}
    have = (n.get("type"), n.get("mac"), n.get("remoteVtep")) if n else None
    if have != ((("remote", mac, vtep)) if mac else None):
        return "%s vni %d %s: zebra has %s, expected %s via %s" % (
            leaf.name,
            vni,
            ip,
            n,
            mac,
            vtep,
        )
    out = leaf.cmd_raises("ip -j neigh show dev vlan%d" % vni)
    macs = [e.get("lladdr") for e in json.loads(out or "[]") if e.get("dst") == ip]
    if macs != ([mac] if mac else []):
        return "%s vlan%d %s: kernel has %s, expected %s" % (
            leaf.name,
            vni,
            ip,
            macs,
            mac,
        )
    return None


def fdb_rows(leaf, mac):
    "Every FDB entry of mac: the bridge's and vxlan0's own."
    out = json.loads(leaf.cmd_raises("bridge -d -j fdb show") or "[]")
    return [e for e in out if e.get("mac") == mac]


def gr_reads(leaf, mac):
    """The lines of leaf's zebra.log for a static kernel entry of mac that
    zebra read in graceful restart while it had the MAC already."""
    cmd = "grep 'EVPN-GR: Remote sticky MAC %s .* exists' %s/zebra.log || true" % (
        mac,
        leaf.gearlogdir,
    )
    return leaf.run(cmd).splitlines()


def fdb_entries(leaf, mac):
    "The bridge's entry of mac on vlan 100 and vxlan0's own entry (nhid)."
    out = json.loads(leaf.cmd_raises("bridge -j fdb show br bridge") or "[]")
    master = [e for e in out if e.get("mac") == mac and e.get("vlan") == 100]
    own = [e for e in out if e.get("mac") == mac and e.get("nhid")]
    return (master[0] if master else None), (own[0] if own else None)


# The bridge's entries of a MAC on a port, with a VLAN, over netlink:
# state and activity tracking bits (NFEA_ACTIVITY_NOTIFY, None without),
# which iproute2 5.15 does not show.
FDB_READER = r"""
import json, socket, struct, sys
mac, port = sys.argv[1:3]
want, ifindex = bytes.fromhex(mac.replace(":", "")), socket.if_nametoindex(port)
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
s.bind((0, 0))
ndm = struct.pack("=BBHiHBB", socket.AF_BRIDGE, 0, 0, 0, 0, 0, 0)
s.send(struct.pack("=IHHII", 16 + len(ndm), 30, 0x301, 1, 0) + ndm)

def attrs(buf):
    while len(buf) >= 4:
        n, t = struct.unpack_from("=HH", buf)
        if n < 4:
            return
        yield t & 0x3FFF, buf[4:n]
        buf = buf[(n + 3) & ~3:]

out, done = [], False
while not done:
    buf = s.recv(65536)
    while len(buf) >= 16:
        n, t, _, seq, _ = struct.unpack_from("=IHHII", buf)
        msg, buf = buf[16:n], buf[(n + 3) & ~3:]
        if t in (2, 3):
            done = True
            break
        _, _, _, idx, state, _, _ = struct.unpack_from("=BBHiHBB", msg)
        a = dict(attrs(msg[12:]))
        if idx != ifindex or a.get(2) != want or 5 not in a:
            continue
        nfy = dict(attrs(a[14])).get(1) if 14 in a else None
        out.append({"vlan": struct.unpack("=H", a[5])[0], "state": state,
                    "notify": nfy[0] if nfy else None})
print(json.dumps(out))
"""

# One frame with a source MAC out of a device: a host behind it sends.
FRAME = r"""
import socket, sys
mac, dev = sys.argv[1:3]
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
sock.bind((dev, 0))
sock.send(b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) + b"\x08\x06" + bytes(28))
"""

NUD_NOARP = 0x40
FDB_NOTIFY_BIT, FDB_NOTIFY_INACTIVE_BIT = 1, 2


def leaf_python(leaf, script, *args):
    "Run script with args in the namespace of leaf, its output."
    p = leaf.popen(
        ["python3", "-c", script] + list(args),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return p.communicate()[0]


def check_tracked_inactive(leaf, port, mac):
    """zebra has mac local inactive without peer state, and the bridge's
    entry on port is dynamic with activity tracking, marked inactive: the
    kernel tells zebra when the host sends."""
    out = leaf_python(leaf, FDB_READER, mac, port)
    try:
        entries = json.loads(out)
    except ValueError:
        return "%s %s: FDB read failed: %s" % (leaf.name, port, out)
    if len(entries) != 1:
        return "%s %s %s: entries %s" % (leaf.name, port, mac, entries)
    e = entries[0]
    if e["state"] & NUD_NOARP:
        return "%s %s %s: %s, still static" % (leaf.name, port, mac, e)
    if e["notify"] != FDB_NOTIFY_BIT | FDB_NOTIFY_INACTIVE_BIT:
        return "%s %s %s: %s, expected tracked and inactive (notify %d)" % (
            leaf.name,
            port,
            mac,
            e,
            FDB_NOTIFY_BIT | FDB_NOTIFY_INACTIVE_BIT,
        )
    m = zebra_mac(leaf, 100, mac) or {}
    if (
        m.get("type") != "local"
        or not m.get("localInactive")
        or m.get("peerActive")
        or m.get("peerProxy")
    ):
        return "%s vni 100 %s: %s, expected local inactive, no peer state" % (
            leaf.name,
            mac,
            m,
        )
    return None


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
