#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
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
import re
import signal
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.evpn import evpn_vxlan_dynamic_nh_fdb_reject
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_edge_common import (
    config,
    HOSTS,
    LEAF_LO,
    ROOT,
    VMAC4,
    any_mac,
    base_dataplane,
    check_std,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    host_mac,
    host_ports,
    mode1_devices,
    access_port,
    irb_mode2,
    VMAC6,
    add_macvlan,
    add_svi,
    mode2_devices,
    ping,
    start,
    std_routes,
    std_services,
    unique_ip,
    unique_ip6,
    unique_mac,
    vip,
    MODULE,
    VPLS,
    bd,
    check_oper_setting,
    effective,
    irb_mode1,
    services,
    set_leaf,
    set_levels,
    set_setting,
    vni_map,
    vpls,
    vpls_merge,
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
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# the injector: ExaBGP 6
#

EXABGP6_CONF = """neighbor 10.20.1.2 {
	router-id %s;
	local-address %s;
	local-as 65000;
	peer-as 65000;
	family {
		l2vpn evpn;
	}
}
""" % (
    INJ_IP,
    INJ_IP,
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
    bgpd restarted from frr.conf has lost it."""
    config(
        leaf2,
        "\n".join(
            [
                "configure terminal",
                "router bgp 65000",
                " neighbor %s remote-as 65000" % INJ_IP,
                " neighbor %s passive" % INJ_IP,
                " neighbor %s timers 3 10" % INJ_IP,
                " address-family l2vpn evpn",
                "  neighbor %s activate" % INJ_IP,
            ]
        ),
    )


def inject(tgen, routes):
    """(Re)start ExaBGP with routes, wait until leaf2 accepted all of them.
    Stopping the old one withdraws its routes."""
    stop_injector()
    leaf2 = tgen.gears["leaf2"]
    injector_peer(leaf2)
    expect(check_injected_gone, leaf2, count=30)
    conf = os.path.join(tgen.logdir, "exabgp6.conf")
    with open(conf, "w") as f:
        f.write(EXABGP6_CONF)
    path = os.path.join(tgen.logdir, "inject-routes.json")
    with open(path, "w") as f:
        json.dump(routes, f)
    log = open(os.path.join(tgen.logdir, "exabgp6.log"), "a")
    injector["proc"] = tgen.gears["spine"].popen(
        ["env"] + EXABGP6_ENV + [EXABGP6, LAUNCHER, conf, path],
        stdout=log,
        stderr=log,
    )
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
    the removed ones."""
    path = os.path.join(tgen.logdir, "inject-routes.json")
    with open(path, "w") as f:
        json.dump(routes, f)
    injector["proc"].send_signal(signal.SIGUSR1)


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


def test_peer_irb_routes_kept_by_bgp():
    """leaf2's bgpd keeps all of leaf1's IRB routes, the anycast ones whose
    MAC leaf2 owns too included."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    routes = std_routes("leaf1")
    for vni in (100, 200):
        expect(check_type2, leaf2, leaf1, vni, routes[vni])


def test_remote_mac_echo_logged_with_its_vlan():
    """The kernel echoes a remote MAC that zebra installed, and zebra logs
    the echo with the access VLAN of the MAC's VNI. The leaves have one
    VXLAN device for all VNIs, where that VLAN is the VNI's and not the
    device's. VNI 5030 is carried on VLAN 30 for this test, so a VNI logged
    as the VLAN fails too: every echo on leaf2 of leaf1's MAC in VNI 5030
    has VLAN 30, every echo of leaf1's unique MAC of bridge domain 100 has
    VLAN 100."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    vni, vid, mac30 = 5030, 30, "02:be:ef:00:01:1e"
    want = {mac30: str(vid), unique_mac("leaf1", 100): "100"}

    def unmap(leaf):
        if leaf is leaf1:
            leaf.cmd(
                "bridge fdb del %s dev leaf1-eth1 master static vlan %d" % (mac30, vid)
            )
            leaf.cmd("bridge vlan del vid %d dev leaf1-eth1" % vid)
        leaf.cmd("bridge vlan del vid %d dev vxlan0" % vid)
        leaf.cmd("bridge vlan del vid %d dev bridge self" % vid)

    def vni_up(leaf):
        out = json.loads(leaf.vtysh_cmd("show evpn vni %d json" % vni) or "{}")
        if out.get("vni") == vni:
            return None
        return "%s: no VNI %d yet: %s" % (leaf.name, vni, out)

    def check():
        with open(os.path.join(leaf2.gearlogdir, "zebra.log")) as f:
            got = re.findall(r"dpAdd remote MAC (\S+) VID (\d+)", f.read())
        for mac, v in want.items():
            vids = sorted({g[1] for g in got if g[0] == mac})
            if not vids:
                return "no echo of %s yet" % mac
            if vids != [v]:
                return "echoes of %s with VLANs %s, expected only %s" % (mac, vids, v)
        return None

    try:
        for leaf in (leaf1, leaf2):
            leaf.cmd_raises("bridge vlan add vid %d dev vxlan0" % vid)
            leaf.cmd_raises(
                "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vid, vni)
            )
            leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % vid)
        for leaf in (leaf1, leaf2):
            expect(vni_up, leaf)
        leaf1.cmd_raises("bridge vlan add vid %d dev leaf1-eth1" % vid)
        leaf1.cmd_raises(
            "bridge fdb add %s dev leaf1-eth1 master static vlan %d" % (mac30, vid)
        )
        expect(check)
    finally:
        for leaf in (leaf1, leaf2):
            unmap(leaf)


def test_peer_anycast_routes_stay_local():
    """leaf1's anycast routes do not move leaf2's anycast entries: the MAC
    and the address stay local IRB entries, the bridge keeps the MAC."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    for vni, mac in ((100, VMAC4), (200, any_mac(200))):
        expect(check_mac_local, leaf2, vni, mac)
        expect(check_neigh, leaf2, vni, vip(vni), "local", mac)
        assert check_fdb_not_on_vxlan(leaf2, mac, vni) is None


def test_injected_device_mac_refused():
    """A peer's routes for the MACs of leaf2's bridge and host port, static
    or not, never install: the bridge keeps its local FDB entries, zebra
    has no remote entry."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    br_mac = link_mac(leaf2, "bridge")
    port_mac = link_mac(leaf2, "leaf2-eth1")
    inject(
        tgen,
        [
            route(br_mac, vni=100),
            route(br_mac, "10.0.100.97", vni=100, static=False),
            route(port_mac, vni=200, static=False),
        ],
    )
    expect(check_mac_not_remote, leaf2, 100, br_mac, count=5)
    expect(check_mac_not_remote, leaf2, 200, port_mac, count=5)
    expect(check_neigh, leaf2, 100, "10.0.100.97", None, count=5)
    assert check_fdb_not_on_vxlan(leaf2, br_mac, 100) is None
    assert check_fdb_not_on_vxlan(leaf2, port_mac, 200) is None
    assert check_fdb_local(leaf2, br_mac, 100) is None
    assert check_fdb_local(leaf2, port_mac, 200) is None


def test_injected_unique_mac_refused():
    """A peer's route for leaf2's unique MAC with another address installs
    nothing: the MAC stays leaf2's, the address gets no neighbor."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    umac = unique_mac("leaf2", 100)
    inject(tgen, [route(umac, "10.0.100.99"), route(umac)])
    expect(check_mac_local, leaf2, 100, umac, count=5)
    expect(check_neigh, leaf2, 100, "10.0.100.99", None, count=5)
    expect(check_neigh, leaf2, 100, unique_ip("leaf2", 100), "local", umac, count=5)
    assert check_fdb_not_on_vxlan(leaf2, umac, 100) is None


def test_injected_anycast_mac_variants_not_installed():
    """A peer's routes for the anycast MAC with an address the set lacks,
    without the static flag, with the Default Gateway community or as a
    MAC-only route install nothing: the anycast entries stay local."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(
        tgen,
        [
            route(VMAC4, "10.0.100.98"),
            route(VMAC4, vip(100), static=False),
            route(
                VMAC4, vip(100), static=False, default_gateway=True, rd=INJ_RD % 1100
            ),
            route(VMAC4, static=False),
        ],
    )
    expect(check_mac_local, leaf2, 100, VMAC4, count=5)
    expect(check_neigh, leaf2, 100, "10.0.100.98", None, count=5)
    expect(check_neigh, leaf2, 100, vip(100), "local", VMAC4, count=5)
    assert check_fdb_not_on_vxlan(leaf2, VMAC4, 100) is None


def test_injected_claim_of_anycast_ip_ignored():
    """A peer's static route for the anycast address with another MAC never
    moves the address: it stays on the local anycast MAC."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other = "02:aa:00:00:00:03"
    inject(tgen, [route(other, vip(100)), route(other, vip(200), vni=200)])
    expect(check_neigh, leaf2, 100, vip(100), "local", VMAC4, count=5)
    expect(check_neigh, leaf2, 200, vip(200), "local", any_mac(200), count=5)
    stop_injector()


def test_remote_static_flag_change_in_place():
    """A peer's route that loses the static flag on the same session makes
    the MAC dynamic in the bridge, getting the flag back makes it static
    again. The kernel keeps a sticky entry sticky on a plain replace."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, ip = "02:aa:00:00:00:07", "10.0.100.93"
    inject(tgen, [route(mac, ip)])
    expect(check_fdb_remote, leaf2, mac, 100, True)

    reload_injector(tgen, [route(mac, ip, static=False, seq=1)])
    expect(check_injected_paths, leaf2, INJ_RD % 100, {mac: False})
    expect(check_fdb_remote, leaf2, mac, 100, False)

    reload_injector(tgen, [route(mac, ip, seq=2)])
    expect(check_injected_paths, leaf2, INJ_RD % 100, {mac: True})
    expect(check_fdb_remote, leaf2, mac, 100, True)
    stop_injector()


def test_remote_static_address_wins_over_local_host():
    """leaf2 configures h1's address as a unique address: its static route
    beats leaf1's learned neighbor for h1, leaf1 stops advertising h1's
    MAC/IP and resolves the address to leaf2. h1 announcing itself again
    does not bring the local neighbor back. A kernel binding of the
    address on leaf1, to h1's MAC or to leaf1's own unique MAC, is refused
    for its own reason, and vlan100 gets leaf2's binding back either way."""
    tgen = _tgen()
    leaf1, leaf2, spine = tgen.gears["leaf1"], tgen.gears["leaf2"], tgen.gears["spine"]
    h1 = tgen.gears["h1"]
    h1mac = host_mac(h1)

    expect(ping, leaf1, H1_IP, vrf="t10")
    expect(check_type2, spine, leaf1, 100, [(h1mac, H1_IP)], static=False)

    unique = {"irb": {"unique": {"ipv4": {"address": [H1_IP + "/24"]}}}}
    leaf2.cmd_raises("ip addr add %s/24 dev vlan100" % H1_IP)
    edit_ok(leaf2, "merge", ROOT, vpls_merge(100, unique))
    umac = unique_mac("leaf2", 100)
    expect(check_type2, spine, leaf2, 100, [(umac, H1_IP)])
    expect(check_type2, spine, leaf1, 100, absent=[(h1mac, H1_IP)])
    expect(check_neigh, leaf1, 100, H1_IP, "remote", umac)

    # h1 talks to leaf1's unique address: ARP with h1's address as sender
    for _ in range(3):
        h1.run("ping -c 1 -W 1 %s" % unique_ip("leaf1", 100))
    assert check_type2(spine, leaf1, 100, absent=[(h1mac, H1_IP)]) is None
    assert check_neigh(leaf1, 100, H1_IP, "remote", umac) is None

    # the kernel itself binds the address on leaf1, permanent: it never
    # resolves the address again by itself, only zebra puts leaf2's back
    for claim, reason in (
        (h1mac, "local-remote-static"),
        (unique_mac("leaf1", 100), "local-irb-mac"),
    ):
        before = receive_state(leaf1, 100).get(reason, 0)
        leaf1.cmd_raises(
            "ip neigh replace %s lladdr %s dev vlan100 nud permanent" % (H1_IP, claim)
        )
        expect(check_refused, leaf1, 100, reason, minimum=before + 1)
        expect(check_neigh_kernel_mac, leaf1, "vlan100", H1_IP, umac)
        assert check_neigh(leaf1, 100, H1_IP, "remote", umac) is None
        assert check_type2(spine, leaf1, 100, absent=[(h1mac, H1_IP)]) is None

    path = ROOT + (
        "/l3vpn[name='T10']/vpls[name='bd100']/irb/unique/ipv4/address[.='%s/24']"
        % H1_IP
    )
    edit_ok(leaf2, "delete", path)
    leaf2.cmd_raises("ip addr del %s/24 dev vlan100" % H1_IP)
    expect(check_type2, spine, leaf2, 100, absent=[(umac, H1_IP)])
    expect(ping, leaf1, H1_IP, vrf="t10")
    expect(check_type2, spine, leaf1, 100, [(h1mac, H1_IP)], static=False)


def test_router_mac_of_local_interface_not_imported():
    """leaf2 never imports a peer's route whose router MAC is one of its own
    interface MACs into the VRF. A route whose router MAC becomes local
    leaves the VRF, and comes back once the MAC is gone again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    l3vni(leaf2)
    other = "02:aa:00:00:00:44"
    inject(
        tgen,
        [
            route5("192.0.2.0/24", other),
            route5("198.51.100.0/24", link_mac(leaf2, "bridge")),
        ],
    )
    expect(check_vrf_route, leaf2, "192.0.2.0/24")
    assert check_vrf_route(leaf2, "198.51.100.0/24", present=False) is None

    leaf2.cmd_raises("ip link add rmacx type dummy")
    leaf2.cmd_raises("ip link set rmacx address %s up" % other)
    expect(check_vrf_route, leaf2, "192.0.2.0/24", present=False)
    leaf2.cmd_raises("ip link del rmacx")
    expect(check_vrf_route, leaf2, "192.0.2.0/24")
    assert check_vrf_route(leaf2, "198.51.100.0/24", present=False) is None
    stop_injector()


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


def test_anycast_peers_listed():
    """Each leaf lists the other as peer of both anycast sets, static and
    with the same addresses, and nothing claims its unique MAC."""
    tgen = _tgen()
    for name, peer in (("leaf1", "leaf2"), ("leaf2", "leaf1")):
        leaf = tgen.gears[name]
        for vni in (100, 200):
            expect(check_peer, leaf, vni, LEAF_LO[peer])
        assert "conflict" not in vpls_oper(leaf, 100).get("irb", {}).get("unique", {})


def test_anycast_peer_differences_reported():
    """A peer advertising the anycast MAC with an address the set lacks, or
    without the static flag, or without one of the set's addresses, shows
    up with the difference, and the difference is logged once after 60 s."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, [route(VMAC4, "10.0.100.98"), route(VMAC4, vip(100), static=False)])
    expect(check_peer, leaf2, 100, INJ_IP, static=False, extra=["10.0.100.98"])
    assert check_peer(leaf2, 100, LEAF_LO["leaf1"]) is None

    inject(tgen, [route(VMAC4)])
    expect(check_peer, leaf2, 100, INJ_IP, missing=[vip(100)])

    log = os.path.join(leaf2.gearlogdir, "zebra.log")
    text = (
        "bd100 anycast gw: peers advertise the set differently for 60 s: %s:" % INJ_IP
    )

    def logged():
        try:
            with open(log) as f:
                n = f.read().count(text)
        except FileNotFoundError:
            n = 0
        return None if n == 1 else "logged %d times" % n

    expect(logged, count=90)
    stop_injector()
    expect(check_peer, leaf2, 100, INJ_IP, present=False)


def test_unique_mac_conflict_reported():
    """A peer's route for leaf2's unique MAC lists the peer as conflict of
    the unique set and counts as unique-mac refusal."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    umac = unique_mac("leaf2", 100)
    inject(tgen, [route(umac, "10.0.100.99")])

    def conflict():
        u = vpls_oper(leaf2, 100).get("irb", {}).get("unique", {})
        c = {e["vtep"]: e for e in u.get("conflict", [])}
        want = {"vtep": INJ_IP, "address": ["10.0.100.99"]}
        return None if c.get(INJ_IP) == want else "conflicts %s" % c

    expect(conflict)
    expect(
        check_refused,
        leaf2,
        100,
        "unique-mac",
        last={
            "reason": "unique-mac",
            "mac": umac,
            "vtep": INJ_IP,
            "address": "10.0.100.99",
        },
    )
    stop_injector()


def test_address_claims_reported():
    """A peer advertising an anycast address or a unique address of leaf2
    with another MAC shows up with that MAC: as peer of the anycast set,
    lacking the address with the set's MAC, and as conflict of the unique
    set. Each new claim counts as irb-address refusal, although bgpd keeps
    the local route as best and zebra is never asked to install the claim."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other, other2 = "02:aa:00:00:00:0c", "02:aa:00:00:00:0d"
    uip = unique_ip("leaf2", 100)
    before = receive_state(leaf2, 100).get("irb-address", 0)
    inject(tgen, [route(other, vip(100)), route(other2, uip)])
    expect(check_peer, leaf2, 100, INJ_IP, missing=[vip(100)], other_macs=[other])

    def conflict():
        u = vpls_oper(leaf2, 100).get("irb", {}).get("unique", {})
        c = {e["vtep"]: e for e in u.get("conflict", [])}
        want = {"vtep": INJ_IP, "address": [uip], "other-mac": [other2]}
        return None if c.get(INJ_IP) == want else "conflicts %s" % c

    expect(conflict)
    expect(check_refused, leaf2, 100, "irb-address", minimum=before + 2)
    stop_injector()
    expect(check_peer, leaf2, 100, INJ_IP, present=False)


def test_refusals_counted():
    """The earlier refusals are counted per reason: device MACs and the
    claim of an IRB address by a peer on leaf2, the local host that lost
    its address to leaf2's static route on leaf1."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    expect(check_refused, leaf2, 100, "device-mac")
    expect(check_refused, leaf2, 200, "device-mac")
    expect(check_refused, leaf2, 100, "irb-address")
    expect(check_refused, leaf2, 200, "irb-address")
    expect(check_refused, leaf1, 100, "local-remote-static")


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


def test_default_gateway_community_knob():
    """In every state of the node and domain defaults and the bridge domain
    override, a route with the default gateway community and without the
    static flag installs static exactly where the effective value is
    as-static, and a peer's anycast route with it is a static peer there.
    Routes with the static flag stay static and routes with neither stay
    dynamic whatever the knob says. Bridge domain 200 has no override and
    follows the domain, then the node. oper-receive and receive-origin of
    both bridge domains say the value in use and its level. Each change
    applies in place, both ways."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    dg_only = route(
        "02:aa:00:00:00:05", "10.0.100.95", static=False, default_gateway=True
    )
    dg_static = route("02:aa:00:00:00:06", "10.0.100.94", default_gateway=True)
    static_only = route("02:aa:00:00:00:08", "10.0.100.92")
    plain = route("02:aa:00:00:00:09", "10.0.100.91", static=False)
    dg_only_200 = route(
        "02:aa:00:00:00:0a", "10.0.200.95", vni=200, static=False, default_gateway=True
    )
    anycast_dg = route(VMAC4, vip(100), static=False, default_gateway=True)
    inject(tgen, [dg_only, dg_static, static_only, plain, dg_only_200, anycast_dg])

    for glob, domain, bridge in DG_STATES:
        values = {"global": glob, "domain": domain, "bridge-domain": bridge}
        set_levels(leaf2, "default-gateway-community/receive", values)
        v100 = effective(values, default="ignore")
        v200 = effective(values, ("global", "domain"), default="ignore")
        on100 = v100[0] == "as-static"
        on200 = v200[0] == "as-static"
        state = "global %s, domain %s, bd100 %s" % (glob, domain, bridge)
        for vni, (value, origin) in ((100, v100), (200, v200)):
            expect(
                check_oper_setting,
                leaf2,
                vni,
                "default-gateway-community",
                "oper-receive",
                value,
                "receive-origin",
                origin,
                count=15,
            )
        for r, vni, static in (
            (dg_only, 100, on100),
            (dg_static, 100, True),
            (static_only, 100, True),
            (plain, 100, False),
            (dg_only_200, 200, on200),
        ):
            expect(check_fdb_remote, leaf2, r["mac"], vni, static, count=15)
        expect(check_peer, leaf2, 100, INJ_IP, static=on100, count=15)
        assert check_fdb_remote(leaf2, dg_only["mac"], 100, on100) is None, state

    stop_injector()


def test_default_gateway_community_local_host():
    """A host behind leaf2 sending from a MAC a peer advertises with the
    default gateway community only takes the MAC over while the community
    does not count as static. While it does, the bridge keeps the peer's
    sticky entry and the MAC stays remote."""
    tgen = _tgen()
    leaf2, h2 = tgen.gears["leaf2"], tgen.gears["h2"]
    mac = "02:aa:00:00:00:0b"
    orig = host_mac(h2)
    gw = route(mac, "10.0.200.94", vni=200, static=False, default_gateway=True)

    def check_mac(kind):
        m = zebra_mac(leaf2, 200, mac)
        return (
            None
            if m and m.get("type") == kind
            else "leaf2 %s: %s, expected %s" % (mac, m, kind)
        )

    def host_sends():
        h2.run("ip link set h2-eth0 address %s" % mac)
        h2.run("ping -c 2 -W 1 %s" % vip(200))
        h2.run("ip link set h2-eth0 address %s" % orig)

    set_default_gateway_community(leaf2, "as-static")
    inject(tgen, [gw])
    expect(check_fdb_remote, leaf2, mac, 200, True)
    host_sends()
    assert check_mac("remote") is None
    expect(check_fdb_remote, leaf2, mac, 200, True)

    set_default_gateway_community(leaf2, "ignore")
    expect(check_fdb_remote, leaf2, mac, 200, False)
    host_sends()
    expect(check_mac, "local")

    stop_injector()
    set_default_gateway_community(leaf2, None)
    h2.run("ip neigh flush all")


#
# refused routes over time: parked and installed when the owner changes
#


def check_neigh_kernel(leaf, dev, ip, present):
    out = leaf.cmd_raises("ip -j neigh show dev %s" % dev)
    have = [n for n in json.loads(out or "[]") if n.get("dst") == ip]
    if bool(have) == present:
        return None
    return "%s %s: neighbor %s %s" % (leaf.name, dev, ip, have or "missing")


def test_refused_route_replaces_binding():
    """A peer route for an address installs, then a route with a higher
    sequence binds the address to the MAC of leaf2's bridge. BGP selects
    it, zebra refuses it, and the binding it replaces goes too: neither
    zebra nor the kernel keep the old one. Withdrawn, the old route is the
    best again and installs."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ip, other = "10.0.100.80", "02:aa:00:00:00:50"
    old = route(other, ip, static=False)
    inject(tgen, [old])
    expect(check_neigh, leaf2, 100, ip, "remote", other)
    expect(check_neigh_kernel, leaf2, "vlan100", ip, True)
    reload_injector(
        tgen, [old, route(link_mac(leaf2, "bridge"), ip, static=False, seq=1)]
    )
    expect(check_injected, leaf2, 2)
    expect(check_neigh, leaf2, 100, ip, None)
    expect(check_neigh_kernel, leaf2, "vlan100", ip, False)
    reload_injector(tgen, [old])
    expect(check_injected, leaf2, 1)
    expect(check_neigh, leaf2, 100, ip, "remote", other)
    stop_injector()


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


def test_device_mac_comes_and_goes():
    """A peer's MAC that a device on leaf2 takes leaves zebra and the
    VXLAN port, also while the device is down, and comes back when the
    device goes. A route refused on arrival installs once the device
    with its MAC goes away."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, mac2 = "02:aa:00:00:00:51", "02:aa:00:00:00:52"
    before = receive_state(leaf2, 100).get("device-mac", 0)
    leaf2.cmd_raises("ip link add devy type dummy")
    leaf2.cmd_raises("ip link set devy address %s up" % mac2)
    inject(tgen, [route(mac, static=False), route(mac2, static=False)])
    expect(check_fdb_remote, leaf2, mac, 100, False)
    assert check_remote_mac(leaf2, 100, mac2, False) is None

    leaf2.cmd_raises("ip link add devx type dummy")
    leaf2.cmd_raises("ip link set devx address %s up" % mac)
    expect(check_remote_mac, leaf2, 100, mac, False)
    expect(check_fdb_not_on_vxlan, leaf2, mac, 100)
    expect(check_refused, leaf2, 100, "device-mac", minimum=before + 2)
    leaf2.cmd_raises("ip link set devx down")
    assert check_remote_mac(leaf2, 100, mac, False) is None
    leaf2.cmd_raises("ip link del devx")
    expect(check_fdb_remote, leaf2, mac, 100, False)
    expect(check_remote_mac, leaf2, 100, mac, True)

    leaf2.cmd_raises("ip link del devy")
    expect(check_fdb_remote, leaf2, mac2, 100, False)
    expect(check_remote_mac, leaf2, 100, mac2, True)
    stop_injector()


def test_router_mac_of_down_interface_not_imported():
    """A down interface still owns its MAC: a route whose router MAC it is
    stays out of the VRF until the interface is gone."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    rmac = "02:aa:00:00:00:45"
    inject(tgen, [route5("203.0.113.0/24", rmac)])
    expect(check_vrf_route, leaf2, "203.0.113.0/24")
    leaf2.cmd_raises("ip link add rmacy type dummy")
    leaf2.cmd_raises("ip link set rmacy address %s up" % rmac)
    expect(check_vrf_route, leaf2, "203.0.113.0/24", present=False)
    leaf2.cmd_raises("ip link set rmacy down")
    assert check_vrf_route(leaf2, "203.0.113.0/24", present=False) is None
    leaf2.cmd_raises("ip link del rmacy")
    expect(check_vrf_route, leaf2, "203.0.113.0/24")
    stop_injector()


def test_held_address_refused_in_every_route_mode():
    """leaf2's anycast set of bd100 holds its address whatever it
    advertises: with routes mac or none a peer's route for the address
    with another MAC is refused as with mac-ip, the address stays leaf2's
    own and the peer is reported with the other MAC."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other = "02:aa:00:00:00:53"
    before = receive_state(leaf2, 100).get("irb-address", 0)
    inject(tgen, [route(other, vip(100), static=False)])
    expect(check_refused, leaf2, 100, "irb-address", minimum=before + 1)
    try:
        for mode in ("mac", "none", "mac-ip"):
            set_leaf(leaf2, 100, "irb/anycast[name=gw]/advertise/routes", mode)
            # the set's own route goes, BGP selects the peer's
            expect(
                check_type2,
                tgen.gears["spine"],
                leaf2,
                100,
                absent=[] if mode == "mac-ip" else [(VMAC4, vip(100))],
            )
            expect(check_neigh, leaf2, 100, vip(100), "local", VMAC4)
            assert check_neigh(leaf2, 100, vip(100), "local", VMAC4) is None, mode
            # the claim is reported whatever the set exports (static
            # covers the peer's routes with the set's MAC: it has none)
            expect(
                check_peer, leaf2, 100, INJ_IP, missing=[vip(100)], other_macs=[other]
            )
    finally:
        edit_ok(
            leaf2, "remove", VPLS.format(bd(100)) + "/irb/anycast[name='gw']/advertise"
        )
        stop_injector()
    expect(check_neigh, leaf2, 100, vip(100), "local", VMAC4)


def test_static_route_beats_moved_local_host():
    """h2 moved to leaf2 from a peer, so leaf2's entry for it has a
    sequence above 0. A peer's static route for h2's MAC and address with sequence 0
    still takes over, as BGP selects it: zebra installs it sticky, and
    h2's own traffic and ARP on leaf2 do not bring the local entry back,
    the same MAC included."""
    tgen = _tgen()
    leaf2, h2 = tgen.gears["leaf2"], tgen.gears["h2"]
    mac, ip = host_mac(h2), HOSTS["h2"]["ip"]
    # one more than leaf2's own, so the peer's route wins and h2 moves
    seq = (zebra_mac(leaf2, 200, mac) or {}).get("localSequence", 0) + 1
    inject(tgen, [route(mac, vni=200, static=False, seq=seq)])
    expect(check_remote_mac, leaf2, 200, mac, True)
    expect(ping, h2, vip(200))
    expect(check_mac_local, leaf2, 200, mac, irb=False)
    before = receive_state(leaf2, 200).get("local-remote-static", 0)

    reload_injector(tgen, [route(mac, ip, vni=200, static=True, seq=0)])
    expect(check_remote_mac, leaf2, 200, mac, True)
    expect(check_neigh, leaf2, 200, ip, "remote", mac)
    expect(check_fdb_remote, leaf2, mac, 200, True)
    for _ in range(3):
        h2.run("ping -c 1 -W 1 %s" % vip(200))
        leaf2.run("ip vrf exec t10 ping -c 1 -W 1 %s" % ip)
    assert check_neigh(leaf2, 200, ip, "remote", mac) is None
    assert check_remote_mac(leaf2, 200, mac, True) is None
    expect(check_refused, leaf2, 200, "local-remote-static", minimum=before + 1)
    stop_injector()
    h2.run("ip neigh flush all")


def test_default_gateway_policy_follows_the_binding():
    """bd200 reads the default gateway community as static, a peer's route
    with only the community installs sticky. Without the bridge domain
    VNI 200 falls back to ignore and the entry becomes dynamic; with the
    bridge domain back it is sticky again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:54"
    set_default_gateway_community(leaf2, "as-static", vni=200)
    inject(tgen, [route(mac, vni=200, static=False, default_gateway=True)])
    expect(check_fdb_remote, leaf2, mac, 200, True)
    edit_ok(leaf2, "remove", VPLS.format(bd(200)))
    expect(check_fdb_remote, leaf2, mac, 200, False)
    edit_ok(leaf2, "merge", ROOT, services(vpls(200, irb_mode1(200))))
    set_default_gateway_community(leaf2, "as-static", vni=200)
    expect(check_fdb_remote, leaf2, mac, 200, True)
    set_default_gateway_community(leaf2, None, vni=200)
    expect(check_fdb_remote, leaf2, mac, 200, False)
    stop_injector()
    expect(check_std, tgen, "leaf2", only_irb=True)


def test_peer_list_follows_address_removal():
    """leaf2's anycast set gets a second address, a peer claims it with
    another MAC. Once the set drops the address the claim is no longer
    reported."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other, vip2 = "02:aa:00:00:00:55", "10.0.100.2"
    gw = VPLS.format(bd(100)) + "/irb/anycast[name='gw']"
    leaf2.cmd_raises("ip addr add %s/32 dev gw100" % vip2)
    set_leaf(leaf2, 100, "irb/anycast[name=gw]/ipv4", [vip(100), vip2])
    inject(tgen, [route(VMAC4, vip(100)), route(VMAC4, vip2), route(other, vip2)])
    expect(check_peer, leaf2, 100, INJ_IP, other_macs=[other])
    edit_ok(leaf2, "delete", gw + "/ipv4[.='%s']" % vip2)
    leaf2.cmd_raises("ip addr del %s/32 dev gw100" % vip2)
    expect(check_peer, leaf2, 100, INJ_IP, extra=[vip2])
    stop_injector()


def test_peer_list_incomplete_past_256_paths():
    """256 peer paths for leaf2's anycast MAC, leaf1's and 255 of the
    injector without the address: the injector lacks the address. One
    more and bgpd cannot report all paths, so zebra does not claim to know
    what a peer lacks, nor whether all of its routes are static."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    paths = [route(VMAC4, rd="10.20.1.9:%d" % (1000 + i)) for i in range(256)]
    inject(tgen, paths[:255])
    expect(check_peer, leaf2, 100, INJ_IP, missing=[vip(100)])
    reload_injector(tgen, paths)
    expect(check_injected, leaf2, 256)
    expect(check_peer, leaf2, 100, INJ_IP, static=None)
    assert check_peer(leaf2, 100, LEAF_LO["leaf1"], static=None) is None
    stop_injector()
    expect(check_peer, leaf2, 100, INJ_IP, present=False)


def test_peer_list_goes_with_bgpd():
    """zebra forgets what bgpd told about its paths when bgpd goes: while
    leaf2's bgpd is down no peer is listed, after its restart leaf1 is
    again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    expect(check_peer, leaf2, 100, LEAF_LO["leaf1"])
    kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
    expect(check_peer, leaf2, 100, LEAF_LO["leaf1"], present=False)
    start_router_daemons(tgen, "leaf2", ["bgpd"])
    expect(check_peer, leaf2, 100, LEAF_LO["leaf1"], count=90)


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


def test_released_mac_keeps_the_newer_binding():
    """A peer binds an address to the MAC of a device on leaf2, refused,
    then to another MAC, installed. When the device goes away, its MAC
    installs from BGP's MAC route, and zebra and the kernel keep the newer
    binding of the address: the refused route was replaced, not parked for
    later, and no BGP update follows. The other way round, the refused
    route replaces the installed one, and an ownership change of the
    replaced MAC brings only that MAC back, not its binding."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ip, dev_mac, other = "10.0.100.81", "02:aa:00:00:00:56", "02:aa:00:00:00:57"
    leaf2.cmd_raises("ip link add devz type dummy")
    leaf2.cmd_raises("ip link set devz address %s up" % dev_mac)
    refused = route(dev_mac, ip, static=False, seq=1)
    newer = route(other, ip, static=False, seq=1)
    inject(tgen, [refused])
    expect(check_neigh, leaf2, 100, ip, None)
    reload_injector(tgen, [refused, newer])
    expect(check_injected, leaf2, 2)
    expect(check_neigh, leaf2, 100, ip, "remote", other)
    leaf2.cmd_raises("ip link del devz")
    # the ownership change has run once the released MAC is in
    expect(check_remote_mac, leaf2, 100, dev_mac, True)
    assert check_neigh(leaf2, 100, ip, "remote", other) is None
    expect(check_neigh_kernel_mac, leaf2, "vlan100", ip, other)

    # the device takes the MAC again: the route of the newer binding stays
    leaf2.cmd_raises("ip link add devz type dummy")
    leaf2.cmd_raises("ip link set devz address %s up" % dev_mac)
    stop_injector()
    inject(tgen, [newer])
    expect(check_neigh, leaf2, 100, ip, "remote", other)
    reload_injector(tgen, [newer, route(dev_mac, ip, static=False, seq=1)])
    expect(check_injected, leaf2, 2)
    expect(check_neigh, leaf2, 100, ip, None)
    # the replaced MAC changes hands: its old binding stays out
    leaf2.cmd_raises("ip link add devw type dummy")
    leaf2.cmd_raises("ip link set devw address %s up" % other)
    expect(check_remote_mac, leaf2, 100, other, False)
    leaf2.cmd_raises("ip link del devw")
    expect(check_remote_mac, leaf2, 100, other, True)
    assert check_neigh(leaf2, 100, ip, None) is None
    leaf2.cmd_raises("ip link del devz")
    expect(check_neigh, leaf2, 100, ip, "remote", dev_mac)
    stop_injector()


def test_configured_device_mac_follows_the_kernel():
    """devc has FRR configuration, so zebra keeps its interface when Linux
    deletes it. Its MAC belongs to leaf2 while the kernel has the device:
    down it still refuses a peer's route for the MAC, deleted it lets the
    route in, created again it refuses it once more, and deleted again it
    lets it in again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:58"
    config(leaf2, "configure terminal\ninterface devc\n description test")
    try:
        leaf2.cmd_raises("ip link add devc type dummy")
        leaf2.cmd_raises("ip link set devc address %s up" % mac)
        inject(tgen, [route(mac, static=False)])
        expect(check_refused, leaf2, 100, "device-mac", last={"mac": mac})
        assert check_remote_mac(leaf2, 100, mac, False) is None
        leaf2.cmd_raises("ip link set devc down")
        expect(check_remote_mac, leaf2, 100, mac, False, count=5)
        for _ in range(2):
            leaf2.cmd_raises("ip link del devc")
            expect(check_remote_mac, leaf2, 100, mac, True)
            expect(check_fdb_remote, leaf2, mac, 100, False)
            leaf2.cmd_raises("ip link add devc type dummy")
            leaf2.cmd_raises("ip link set devc address %s up" % mac)
            expect(check_remote_mac, leaf2, 100, mac, False)
            expect(check_fdb_not_on_vxlan, leaf2, mac, 100)
        leaf2.cmd_raises("ip link del devc")
        expect(check_remote_mac, leaf2, 100, mac, True)
    finally:
        stop_injector()
        leaf2.run("ip link del devc")
        config(leaf2, "configure terminal\nno interface devc")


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
    if injector.get("es"):
        return
    es_bond(tgen.gears["leaf1"], 2)
    es_bond(tgen.gears["leaf2"], 1)
    injector["es"] = True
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


def test_frozen_mac_taken_by_gateway():
    """h2's MAC, with an address on it, moves to a peer and back until
    duplicate address detection freezes it as local, not advertised, and
    the address with it. Then a second anycast set of VNI 200 takes the
    MAC and the address: once the freeze would have ended, leaf2 still
    advertises exactly the set's route (mac-ip, no MAC-only route), and
    zebra has no duplicate, neither the MAC nor the address."""
    tgen = _tgen()
    leaf2, spine, h2 = tgen.gears["leaf2"], tgen.gears["spine"], tgen.gears["h2"]
    mac, addr, freeze = "02:aa:00:00:00:64", "10.0.200.98", 30
    orig = host_mac(h2)
    bgp = "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
    gw2 = {"name": "gw2", "mac": mac, "ipv4": [addr]}

    def host_sends():
        h2.run("ip link set h2-eth0 address %s" % mac)
        h2.run("ip addr add %s/24 dev h2-eth0" % addr)
        h2.run("ping -c 1 -W 1 -I %s %s" % (addr, vip(200)))
        h2.run("ip addr del %s/24 dev h2-eth0" % addr)
        h2.run("ip link set h2-eth0 address %s" % orig)

    def duplicate():
        m = zebra_mac(leaf2, 200, mac) or {}
        return None if m.get("isDuplicate") else "%s not duplicate: %s" % (mac, m)

    def routes():
        return check_type2(
            spine, leaf2, 200, present=[(mac, addr)], exact=True, only_macs=[mac]
        )

    config(
        leaf2,
        bgp
        # an earlier daemon restart may leave it off
        + "dup-addr-detection\n"
        + "dup-addr-detection max-moves 3 time 60\n"
        + "dup-addr-detection freeze %d\n" % freeze,
    )
    try:
        # the peer takes the MAC, h2 takes it back, until frozen as local
        seq = 0
        for _ in range(6):
            seq += 5
            routes_now = [route(mac, vni=200, static=False, seq=seq)]
            if seq == 5:
                inject(tgen, routes_now)
            else:
                reload_injector(tgen, routes_now)
            expect(check_remote_mac, leaf2, 200, mac, True)
            host_sends()
            expect(check_mac_local, leaf2, 200, mac, irb=False)
            if duplicate() is None:
                break
        expect(duplicate)
        expect(local_duplicate_neigh, leaf2, mac, addr)
        add_macvlan(leaf2, "gw200b", "vlan200", mac)
        leaf2.cmd_raises("ip addr add %s/32 dev gw200b" % addr)
        irb = {"anycast": [gw2], "dataplane": {"linux": {"anycast-on-svi": "gw"}}}
        edit_ok(leaf2, "merge", ROOT, services(vpls(200, irb)))
        expect(check_mac_is_gateway, leaf2, mac, 200)
        expect(routes)
        # past the freeze: an extra route would show up meanwhile
        topotest.run_and_expect(
            lambda: routes() is not None, True, count=freeze + 5, wait=1
        )
        res = routes()
        assert res is None, "after the freeze: %s" % res
        m = zebra_mac(leaf2, 200, mac) or {}
        assert not m.get("isDuplicate"), "the set's MAC is duplicate: %s" % m
        n = zebra_neigh(leaf2, 200, addr) or {}
        assert n.get("type") == "local" and not n.get("isDuplicate"), (
            "the set's address is duplicate: %s" % n
        )
    finally:
        stop_injector()
        edit_ok(leaf2, "replace", ROOT, std_services("leaf2"))
        leaf2.run("ip link del gw200b")
        config(
            leaf2,
            bgp
            + "no dup-addr-detection freeze %d\n" % freeze
            + "no dup-addr-detection max-moves 3 time 60\n",
        )
        h2.run("ip neigh flush all")
        expect(check_std, tgen, "leaf2", only_irb=True, count=60)


DAD_BGP = "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
# the address h2 moves a MAC with when the test's own address must stay unknown
MOVER = "10.0.200.250"


def resent(check, *args):
    "check, the injector told again while it fails: a quick second reload can be lost"
    res = check(*args)
    if res is not None:
        injector["proc"].send_signal(signal.SIGUSR1)
    return res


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
    if freeze is None:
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

    config(
        leaf2,
        DAD_BGP
        + "dup-addr-detection\n"
        + "dup-addr-detection max-moves 4 time 60\n"
        + "dup-addr-detection freeze %s\n" % freeze,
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
        expect(resent, check_remote_mac, leaf2, 200, mac, True)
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
    expect(resent, frozen_peer, leaf2, mac, addr)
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
    config(
        leaf2,
        DAD_BGP
        + ("no dup-addr-detection freeze %s\n" % freeze if freeze else "")
        + "no dup-addr-detection max-moves 4 time 60\n",
    )
    for a in (addr, MOVER):
        leaf2.run("ip neigh del %s dev vlan200" % a)
    h2.run("ip neigh flush all")
    expect(check_std, tgen, "leaf2", only_irb=True, count=60)


def clear_duplicate_mac(leaf2, mac, vni=200):
    out = leaf2.vtysh_cmd("clear evpn dup-addr vni %d mac %s" % (vni, mac))
    assert "%" not in out, out


def test_frozen_remote_address_stays_out_of_the_kernel():
    """A MAC and an address of it frozen as the peer's (freeze_peer_binding(),
    freeze permanent): zebra keeps the peer's binding and leaves it out of
    the kernel. leaf2's kernel then binds the address to
    leaf2's anycast MAC: zebra refuses that (local-irb-mac) and removes
    it, and after the kernel's delete the frozen binding still stays out.
    Clearing the MAC's duplicate state brings the peer's binding into the
    kernel."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:66", "10.0.200.96"
    try:
        freeze_peer_binding(tgen, mac, addr, "permanent")
        expect(peer_installed, leaf2, mac, addr, False)

        before = receive_state(leaf2, 200).get("local-irb-mac", 0)
        leaf2.cmd_raises(
            "ip neigh replace %s lladdr %s dev vlan200 nud permanent"
            % (addr, any_mac(200))
        )
        expect(check_refused, leaf2, 200, "local-irb-mac", minimum=before + 1)
        expect(check_neigh_kernel, leaf2, "vlan200", addr, False)
        # the kernel's delete has been through zebra: still out, still the peer's
        assert check_neigh_kernel(leaf2, "vlan200", addr, False) is None
        assert frozen_peer(leaf2, mac, addr) is None

        clear_duplicate_mac(leaf2, mac)
        expect(check_neigh_kernel_mac, leaf2, "vlan200", addr, mac)
        n = zebra_neigh(leaf2, 200, addr) or {}
        assert n.get("type") == "remote" and not n.get("isDuplicate"), n
    finally:
        unfreeze_peer_binding(tgen, mac, addr, "permanent")


def test_frozen_peer_released_with_the_freeze():
    """A MAC and an address of it frozen as the peer's, freeze permanent:
    neither in the kernel. The freeze goes, detection stays on: the
    peer's MAC and its binding come into the kernel without a new route
    or a clear, and zebra still reports both as duplicate."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:67", "10.0.200.95"
    freeze = "permanent"
    try:
        freeze_peer_binding(tgen, mac, addr, freeze)
        expect(peer_installed, leaf2, mac, addr, False)

        dad_freeze(leaf2, None, old=freeze)
        freeze = None
        expect(peer_installed, leaf2, mac, addr, True)
        assert frozen_peer(leaf2, mac, addr) is None
    finally:
        unfreeze_peer_binding(tgen, mac, addr, freeze)


def test_frozen_peer_kept_by_a_permanent_freeze():
    """A MAC and an address of it frozen as the peer's for 30 s, neither in
    the kernel. The freeze turns permanent before then: past the 30 s
    both are still frozen and out of the kernel, the old recovery
    deadline went with the change."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:68", "10.0.200.94"
    freeze = 30
    try:
        freeze_peer_binding(tgen, mac, addr, freeze)
        assert peer_installed(leaf2, mac, addr, False) is None
        dad_freeze(leaf2, "permanent")
        # a recovery would end the freeze within the 30 s
        topotest.run_and_expect(
            lambda: frozen_peer(leaf2, mac, addr) is not None,
            True,
            count=freeze + 5,
            wait=1,
        )
        res = frozen_peer(leaf2, mac, addr)
        assert res is None, "past the old deadline: %s" % res
        assert peer_installed(leaf2, mac, addr, False) is None
    finally:
        unfreeze_peer_binding(tgen, mac, addr, "permanent")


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
    topotest.run_and_expect(
        lambda: leaf2_sends(tgen, mac, keys, False, vni) is not None,
        True,
        count=seconds,
        wait=1,
    )
    res = leaf2_sends(tgen, mac, keys, False, vni)
    assert res is None, res


def test_freeze_withdraws_an_advertised_duplicate():
    """Warn-only detection: h2's MAC moves to a peer and back until it is a
    duplicate, h2's at last, and leaf2 advertises it and h2's address
    with it. The freeze comes: leaf2 withdraws both, and keeps them
    withdrawn when the MAC/IP advertisement of the bridge domain is
    switched off and on, which sends BGP all local entries again, and
    when the kernel's entry of the MAC turns sticky and back, an update
    of the frozen MAC that zebra applies, and when h2 speaks again. The
    freeze goes: leaf2 advertises both again, still duplicates."""
    tgen = _tgen()
    leaf2, h2 = tgen.gears["leaf2"], tgen.gears["h2"]
    mac, addr = "02:aa:00:00:00:69", "10.0.200.93"
    keys = [(mac, None), (mac, addr)]
    orig = host_mac(h2)
    freeze = None
    adv = "domain[name=dc]/evpn/mac-ip/advertise"

    def host_sends():
        h2.run("ip link set h2-eth0 address %s" % mac)
        h2.run("ip addr add %s/24 dev h2-eth0" % addr)
        h2.run("ping -c 1 -W 1 -I %s %s" % (addr, vip(200)))

    def local_duplicate(sticky=None):
        m = zebra_mac(leaf2, 200, mac) or {}
        if m.get("type") != "local" or not m.get("isDuplicate"):
            return "leaf2 vni 200 %s: %s, expected local duplicate" % (mac, m)
        if sticky is not None and bool(m.get("stickyMac")) != sticky:
            return "leaf2 vni 200 %s: %s, expected sticky %s" % (mac, m, sticky)
        return None

    def fdb(kind):
        leaf2.cmd_raises(
            "bridge fdb replace %s dev leaf2-eth1 master vlan 200 %s" % (mac, kind)
        )

    config(
        leaf2,
        DAD_BGP + "dup-addr-detection\n" + "dup-addr-detection max-moves 4 time 60\n",
    )
    expect(check_dad_policy, leaf2, None)
    try:
        stop_injector()
        seq = 0
        for _ in range(6):
            host_sends()
            expect(check_mac_local, leaf2, 200, mac, irb=False)
            if local_duplicate() is None:
                break
            local = (zebra_mac(leaf2, 200, mac) or {}).get("localSequence", 0)
            seq = max(seq, local) + 5
            routes_now = [route(mac, vni=200, static=False, seq=seq)]
            if "proc" not in injector:
                inject(tgen, routes_now)
            else:
                reload_injector(tgen, routes_now)
            expect(resent, check_remote_mac, leaf2, 200, mac, True)
        expect(local_duplicate)
        # the peer's route goes, h2 has the MAC alone: warn only, advertised
        stop_injector()
        expect(check_injected_gone, leaf2)
        expect(leaf2_sends, tgen, mac, keys, True)

        dad_freeze(leaf2, "permanent")
        freeze = "permanent"
        expect(leaf2_sends, tgen, mac, keys, False)
        assert local_duplicate() is None

        set_leaf(leaf2, 200, adv, "disable")
        set_leaf(leaf2, 200, adv, "enable")
        expect(check_std, tgen, "leaf2", only_irb=True, count=60)
        stays_withdrawn(tgen, mac, keys, 5)

        fdb("dynamic sticky")
        expect(local_duplicate, sticky=True)
        stays_withdrawn(tgen, mac, keys, 5)
        fdb("dynamic")
        expect(local_duplicate, sticky=False)
        stays_withdrawn(tgen, mac, keys, 5)

        # h2 said nothing for minutes, and the kernel drops a neighbor that
        # nobody used for one once it has many, counted over all namespaces
        # of the machine: h2 speaks again, to a leaf that is still frozen
        h2.run("ping -c 1 -W 1 -I %s %s" % (addr, vip(200)))
        expect(check_neigh, leaf2, 200, addr, "local", mac)
        stays_withdrawn(tgen, mac, keys, 2)

        dad_freeze(leaf2, None, old=freeze)
        freeze = None
        expect(leaf2_sends, tgen, mac, keys, True)
        assert local_duplicate() is None
    finally:
        stop_injector()
        h2.run("ip addr del %s/24 dev h2-eth0" % addr)
        h2.run("ip link set h2-eth0 address %s" % orig)
        edit_ok(leaf2, "replace", ROOT, std_services("leaf2"))
        leaf2.vtysh_cmd("clear evpn dup-addr vni 200 mac %s" % mac)
        unfreeze_peer_binding(tgen, mac, addr, freeze)


def test_frozen_peer_mac_takes_its_addresses_out_of_bgp():
    """h2 has a MAC and an address on it, leaf2 advertises both. The MAC
    moves to a peer and back until it is frozen as the peer's: leaf2
    withdraws the address too, its MAC is not local any more, and the
    freeze does not keep the old advertisement. It stays leaf2's own
    neighbor, a duplicate with the MAC."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:6c", "10.0.200.90"
    keys = [(mac, None), (mac, addr)]
    try:
        freeze_peer_binding(tgen, mac, addr, "permanent", bind="host")
        expect(leaf2_sends, tgen, mac, keys, False)
        assert local_duplicate_neigh(leaf2, mac, addr) is None
        stays_withdrawn(tgen, mac, keys, 5)
    finally:
        unfreeze_peer_binding(tgen, mac, addr, "permanent")


def test_frozen_address_taken_by_gateway():
    """A MAC is frozen as a peer's and leaf2 learns an address on it, a
    duplicate with the MAC. A second anycast set of VNI 200 takes the
    address with a MAC of its own: the address is the set's, bound to the
    set's MAC, and no duplicate any more."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:6d", "10.0.200.89"
    set_mac = "02:aa:00:00:00:6e"
    gw2 = {"name": "gw2", "mac": set_mac, "ipv4": [addr]}

    def the_sets():
        n = zebra_neigh(leaf2, 200, addr) or {}
        if n.get("type") != "local" or n.get("mac") != set_mac:
            return "leaf2 vni 200 %s: %s, expected the set's" % (addr, n)
        return None

    try:
        freeze_peer_binding(tgen, mac, addr, "permanent", bind="late")
        add_macvlan(leaf2, "gw200b", "vlan200", set_mac)
        leaf2.cmd_raises("ip addr add %s/32 dev gw200b" % addr)
        irb = {"anycast": [gw2], "dataplane": {"linux": {"anycast-on-svi": "gw"}}}
        edit_ok(leaf2, "merge", ROOT, services(vpls(200, irb)))
        expect(the_sets)
        n = zebra_neigh(leaf2, 200, addr) or {}
        assert not n.get("isDuplicate"), "the set's address is duplicate: %s" % n
    finally:
        edit_ok(leaf2, "replace", ROOT, std_services("leaf2"))
        leaf2.run("ip link del gw200b")
        unfreeze_peer_binding(tgen, mac, addr, "permanent")


def test_release_keeps_the_address_of_a_moved_mac_withdrawn():
    """A MAC is frozen as a peer's for 30 s, and leaf2 learns an address
    on it: leaf2's own neighbor, a duplicate with the MAC, not advertised.
    The freeze goes: the peer's MAC comes into the kernel and leaf2 still
    does not advertise the address, its MAC is the peer's. The freeze
    comes back and its recovery passes: the same, with neither a
    duplicate any more."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:6a", "10.0.200.92"
    keys = [(mac, addr)]
    freeze = 30

    def mac_in_kernel(present):
        fdb = json.loads(leaf2.cmd_raises("bridge -j fdb show br bridge") or "[]")
        have = any(
            e.get("mac") == mac and e.get("vlan") == 200 and e.get("ifname") == "vxlan0"
            for e in fdb
        )
        return None if have == present else "leaf2 %s on vxlan0: %s" % (mac, have)

    def recovered():
        m = zebra_mac(leaf2, 200, mac) or {}
        n = zebra_neigh(leaf2, 200, addr) or {}
        if m.get("type") != "remote" or m.get("isDuplicate") or n.get("isDuplicate"):
            return "leaf2 vni 200: %s %s, expected no duplicate" % (m, n)
        return None

    try:
        freeze_peer_binding(tgen, mac, addr, freeze, bind="late")
        assert mac_in_kernel(False) is None
        assert leaf2_sends(tgen, mac, keys, False) is None

        dad_freeze(leaf2, None, old=freeze)
        freeze = None
        expect(mac_in_kernel, True)
        assert local_duplicate_neigh(leaf2, mac, addr) is None
        stays_withdrawn(tgen, mac, keys, 5)

        dad_freeze(leaf2, 30)
        freeze = 30
        expect(mac_in_kernel, False)
        expect(recovered, count=freeze + 10)
        expect(mac_in_kernel, True)
        stays_withdrawn(tgen, mac, keys, 5)
    finally:
        unfreeze_peer_binding(tgen, mac, addr, freeze)


def test_cleared_mac_takes_the_recovery_of_its_addresses():
    """A MAC is frozen as a peer's, permanently, and leaf2 learns an
    address on it: leaf2's own neighbor, a duplicate with the MAC. The
    freeze turns into one of 30 s, then the MAC's duplicate state is
    cleared: the address is no duplicate any more, and past the 30 s
    leaf2 still does not advertise it, no recovery of its own was left
    behind."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:6b", "10.0.200.91"
    keys = [(mac, addr)]
    freeze = "permanent"
    try:
        freeze_peer_binding(tgen, mac, addr, freeze, bind="late")
        assert leaf2_sends(tgen, mac, keys, False) is None

        dad_freeze(leaf2, 30)
        freeze = 30
        assert local_duplicate_neigh(leaf2, mac, addr) is None
        clear_duplicate_mac(leaf2, mac)
        n = zebra_neigh(leaf2, 200, addr) or {}
        assert n.get("type") == "local" and not n.get("isDuplicate"), n
        m = zebra_mac(leaf2, 200, mac) or {}
        assert m.get("type") == "remote" and not m.get("isDuplicate"), m
        stays_withdrawn(tgen, mac, keys, freeze + 5)
    finally:
        unfreeze_peer_binding(tgen, mac, addr, freeze)


def test_es_route_survives_device_takeover():
    """A peer's MAC-only route on leaf1's ES 2 carries no VTEP, the ES is
    its nexthop: leaf2 installs it on vxlan0 through the ES's nexthop
    group (static, which every kernel takes with a nexthop group). A
    device on leaf2 takes the MAC and gives it back, and the restored
    entry points to the same nexthop group."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:59"
    inject(tgen, [dict(route(mac), esi=ESI[2])])

    def has_nhid():
        return None if fdb_nhid(leaf2, mac) else "no ES nexthop for %s" % mac

    expect(has_nhid)
    nhid = fdb_nhid(leaf2, mac)
    leaf2.cmd_raises("ip link add devv type dummy")
    leaf2.cmd_raises("ip link set devv address %s up" % mac)
    expect(check_remote_mac, leaf2, 100, mac, False)
    leaf2.cmd_raises("ip link del devv")
    expect(check_remote_mac, leaf2, 100, mac, True)

    def same_nhid():
        got = fdb_nhid(leaf2, mac)
        return None if got == nhid else "nexthop group %s, expected %s" % (got, nhid)

    expect(same_nhid)
    stop_injector()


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


def test_default_gateway_policy_reconciles_sync_routes():
    """A peer's route with only the default gateway community for a MAC
    on leaf2's own ES 1 is a sync route: under ignore zebra keeps a sync
    entry for it, under as-static it is the peer's static entry, which is
    never synced. The policy changes both ways while the route stands."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2 = tgen.gears["leaf2"]
    short_sync_hold(leaf2)
    mac = "02:aa:00:00:00:5a"
    inject(tgen, [dict(route(mac, static=False, default_gateway=True), esi=ESI[1])])
    try:
        expect(check_sync_mac, leaf2, 100, mac, True)
        set_default_gateway_community(leaf2, "as-static", vni=100)
        expect(check_sync_mac, leaf2, 100, mac, False)
        set_default_gateway_community(leaf2, "ignore", vni=100)
        expect(check_sync_mac, leaf2, 100, mac, True)
    finally:
        set_default_gateway_community(leaf2, None, vni=100)
        stop_injector()


def svi_macs(leaf, dev, ip):
    "The MACs the kernel resolves ip to on dev."
    out = leaf.cmd_raises("ip -j neigh show dev %s" % dev)
    return [e.get("lladdr") for e in json.loads(out or "[]") if e.get("dst") == ip]


def test_synced_address_becomes_gateway():
    """A peer's sync route on leaf2's ES 1 binds an address to a host MAC:
    zebra has a local inactive neighbor the peer backs, programs vlan100
    with the host's MAC and leaf2 advertises the address as a proxy. Then
    the anycast set takes the address: the neighbor is the set's, with none
    of the peer's state, vlan100 no longer resolves the address to the
    host, and leaf2 advertises the address with the set's MAC only, not as
    a proxy."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2, spine = tgen.gears["leaf2"], tgen.gears["spine"]
    short_sync_hold(leaf2)
    host, ip = "02:aa:00:00:00:63", "10.0.100.82"
    inject(tgen, [dict(route(host, ip, static=False), esi=ESI[1])])

    def synced():
        n = zebra_neigh(leaf2, 100, ip) or {}
        if n.get("type") != "local" or n.get("mac") != host or not n.get("peerActive"):
            return "leaf2 vni 100 %s: %s, expected a sync entry" % (ip, n)
        return None

    def taken():
        n = zebra_neigh(leaf2, 100, ip) or {}
        if n.get("type") != "local" or n.get("mac") != VMAC4:
            return "leaf2 vni 100 %s: %s, expected the set's" % (ip, n)
        kept = [k for k in ("localInactive", "peerActive", "peerProxy") if n.get(k)]
        if kept:
            return "leaf2 vni 100 %s kept the peer's state %s: %s" % (ip, kept, n)
        return None

    try:
        expect(synced)
        expect(
            lambda: None
            if svi_macs(leaf2, "vlan100", ip) == [host]
            else "no sync entry"
        )
        expect(
            check_type2,
            spine,
            leaf2,
            100,
            present=[(host, ip)],
            static=False,
            must=("ND:Proxy",),
            only_macs=[host],
        )
        leaf2.cmd_raises("ip addr add %s/32 dev gw100" % ip)
        set_leaf(leaf2, 100, "irb/anycast[name=gw]/ipv4", [vip(100), ip])
        expect(taken)
        expect(
            lambda: None
            if host not in svi_macs(leaf2, "vlan100", ip)
            else "vlan100 still resolves %s to %s" % (ip, host)
        )
        expect(check_type2, spine, leaf2, 100, absent=[(host, ip)], only_macs=[host])
        expect(
            check_type2,
            spine,
            leaf2,
            100,
            present=[(VMAC4, ip)],
            must_not=("ND:Proxy",),
            only_macs=[VMAC4],
        )
    finally:
        stop_injector()
        edit_ok(
            leaf2,
            "delete",
            VPLS.format(bd(100)) + "/irb/anycast[name='gw']/ipv4[.='%s']" % ip,
        )
        leaf2.run("ip addr del %s/32 dev gw100" % ip)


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
    edit_ok(leaf, "replace", ROOT, std_services(leaf.name))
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


def test_synced_mac_becomes_gateway_mac():
    """Peer sync routes on leaf2's ES 1 for the IPv6 anycast MAC, MAC-only
    and with a host address, before leaf2 has an IPv6 set: zebra has a
    local inactive MAC and neighbor the peer backs, the MAC on the ES's
    port, and leaf2 advertises the host address as a proxy. Then an IPv6
    anycast set takes the MAC: the MAC is the set's, with none of the
    peer's state, the port no longer has it, and the host address is gone
    from zebra, the SVI and leaf2's routes. Without the set the kept sync
    routes are leaf2's again."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2, spine = tgen.gears["leaf2"], tgen.gears["spine"]
    short_sync_hold(leaf2)
    addr, host = "2001:db8:100::1:1", "10.0.100.83"
    inject(
        tgen,
        [
            dict(route(VMAC6, static=False), esi=ESI[1]),
            dict(route(VMAC6, host, static=False), esi=ESI[1]),
        ],
    )

    def host_synced():
        n = zebra_neigh(leaf2, 100, host) or {}
        if n.get("type") != "local" or n.get("mac") != VMAC6 or not n.get("peerActive"):
            return "leaf2 vni 100 %s: %s, expected a sync entry" % (host, n)
        return None

    try:
        expect(check_sync_mac, leaf2, 100, VMAC6, True)
        expect(host_synced)
        expect(
            lambda: None if port_has_mac(leaf2, "esbond", VMAC6) else "no sync entry"
        )
        expect(
            check_type2,
            spine,
            leaf2,
            100,
            present=[(VMAC6, host)],
            static=False,
            only_macs=[VMAC6],
        )
        v6_set(leaf2, addr)
        expect(check_mac_is_gateway, leaf2, VMAC6)
        expect(
            lambda: "esbond still has %s" % VMAC6
            if port_has_mac(leaf2, "esbond", VMAC6)
            else None
        )
        expect(check_neigh, leaf2, 100, host, None)
        expect(
            lambda: None
            if VMAC6 not in svi_macs(leaf2, "vlan100", host)
            else "vlan100 still resolves %s to %s" % (host, VMAC6)
        )
        expect(
            check_type2,
            spine,
            leaf2,
            100,
            present=[(VMAC6, addr)],
            exact=True,
            only_macs=[VMAC6],
        )
        v6_set_gone(leaf2)
        expect(check_sync_mac, leaf2, 100, VMAC6, True)
        expect(host_synced)
    finally:
        stop_injector()
        v6_set_gone(leaf2)
        expect(check_std, tgen, "leaf2", only_irb=True, count=60)


def test_peer_list_follows_held_addresses_across_zebra_restart():
    """leaf2's anycast set has a second address, a peer claims it with
    another MAC. gw100 loses the address: the set no longer holds it and
    the claim is no longer reported. Back on gw100 it is again, and when
    gw100 loses it while zebra is down, the restarted zebra and bgpd agree
    that it is no longer held."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other, vip2 = "02:aa:00:00:00:5b", "10.0.100.3"
    gw = VPLS.format(bd(100)) + "/irb/anycast[name='gw']"
    leaf2.cmd_raises("ip addr add %s/32 dev gw100" % vip2)
    set_leaf(leaf2, 100, "irb/anycast[name=gw]/ipv4", [vip(100), vip2])
    inject(tgen, [route(VMAC4, vip(100)), route(VMAC4, vip2), route(other, vip2)])
    try:
        expect(check_peer, leaf2, 100, INJ_IP, other_macs=[other])
        leaf2.cmd_raises("ip addr del %s/32 dev gw100" % vip2)
        expect(check_peer, leaf2, 100, INJ_IP)
        leaf2.cmd_raises("ip addr add %s/32 dev gw100" % vip2)
        expect(check_peer, leaf2, 100, INJ_IP, other_macs=[other])

        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        leaf2.cmd_raises("ip addr del %s/32 dev gw100" % vip2)
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_std, tgen, "leaf2", only_irb=True, count=90)
        expect(check_peer, leaf2, 100, INJ_IP, count=60)
    finally:
        stop_injector()
        edit_ok(leaf2, "delete", gw + "/ipv4[.='%s']" % vip2)
        leaf2.run("ip addr del %s/32 dev gw100" % vip2)


def test_sync_route_turns_static_in_place():
    """The peer's route for a MAC on leaf2's ES 1 changes, policy fixed: a
    sync entry while dynamic, none once the peer makes it static, a sync
    entry again when dynamic. Under as-static the Default Gateway community
    does the same: added in place it ends the sync entry, removed it brings
    it back."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2 = tgen.gears["leaf2"]
    short_sync_hold(leaf2)
    mac = "02:aa:00:00:00:5d"

    def peer(**kw):
        return [dict(route(mac, **kw), esi=ESI[1])]

    inject(tgen, peer(static=False))
    try:
        expect(check_sync_mac, leaf2, 100, mac, True)
        reload_injector(tgen, peer(static=True))
        expect(check_sync_mac, leaf2, 100, mac, False)
        reload_injector(tgen, peer(static=False))
        expect(check_sync_mac, leaf2, 100, mac, True)

        set_default_gateway_community(leaf2, "as-static", vni=100)
        reload_injector(tgen, peer(static=False, default_gateway=True))
        expect(check_sync_mac, leaf2, 100, mac, False)
        reload_injector(tgen, peer(static=False))
        expect(check_sync_mac, leaf2, 100, mac, True)
    finally:
        set_default_gateway_community(leaf2, None, vni=100)
        stop_injector()


def test_refused_mac_follows_bgp_selection():
    """A device on leaf2 has the MAC, BGP's best route for it comes from
    VTEP A with sequence 5, refused. A withdraws, BGP selects the route of
    VTEP B with sequence 2. Once the device goes, zebra installs B's route:
    it is BGP's selection, A's is gone."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, vtep_b = "02:aa:00:00:00:5e", "10.20.1.98"
    a = route(mac, static=False, seq=5, rd="10.20.1.9:1100")
    b = dict(route(mac, static=False, seq=2, rd="10.20.1.9:1101"), nexthop=vtep_b)
    leaf2.cmd_raises("ip link add devs type dummy")
    leaf2.cmd_raises("ip link set devs address %s up" % mac)
    try:
        inject(tgen, [a, b])
        expect(check_remote_mac, leaf2, 100, mac, False)
        reload_injector(tgen, [b])
        expect(check_injected, leaf2, 1)
        leaf2.cmd_raises("ip link del devs")

        def from_b():
            m = zebra_mac(leaf2, 100, mac) or {}
            if m.get("type") == "remote" and m.get("remoteVtep") == vtep_b:
                return None
            return "leaf2 vni 100 %s: %s, expected remote from %s" % (mac, m, vtep_b)

        expect(from_b)
    finally:
        stop_injector()
        leaf2.run("ip link del devs")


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


def test_mac_follows_bgp_to_a_lower_sequence():
    """BGP's best route for a MAC comes from VTEP A with sequence 5, VTEP B
    has one with sequence 2. A withdraws: BGP selects B's route, zebra and
    the kernel move the MAC to B. B withdraws: the MAC is gone."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:60"
    a = route(mac, static=False, seq=5, rd="10.20.1.9:1100")
    b = dict(route(mac, static=False, seq=2, rd="10.20.1.9:1101"), nexthop=VTEP_B)
    try:
        inject(tgen, [a, b])
        expect(check_mac_vtep, leaf2, 100, mac, INJ_IP)
        reload_injector(tgen, [b])
        expect(check_injected, leaf2, 1)
        expect(check_mac_vtep, leaf2, 100, mac, VTEP_B)
        reload_injector(tgen, [])
        expect(check_injected, leaf2, 0)
        expect(check_mac_vtep, leaf2, 100, mac, None)
    finally:
        stop_injector()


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


def test_address_follows_bgp_to_a_lower_sequence():
    """An address is bound to MAC A with sequence 5 by VTEP A. A binding to
    MAC B with sequence 2 by VTEP B comes later: BGP keeps A, B's route is
    newer but has the lower sequence. A withdraws: BGP selects B, zebra and
    the kernel move the address to B. A comes back and takes over again. B
    withdraws while A is installed: A stays. A withdraws: zebra and the
    kernel have no binding left."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ip, mac_a, mac_b = "10.0.100.81", "02:aa:00:00:00:61", "02:aa:00:00:00:62"
    a = route(mac_a, ip, static=False, seq=5, rd="10.20.1.9:1100")
    b = dict(route(mac_b, ip, static=False, seq=2, rd="10.20.1.9:1101"), nexthop=VTEP_B)
    try:
        inject(tgen, [a])
        expect(check_neigh_vtep, leaf2, 100, ip, mac_a, INJ_IP)
        reload_injector(tgen, [a, b])
        expect(check_injected, leaf2, 2)
        topotest.run_and_expect(
            lambda: check_neigh_vtep(leaf2, 100, ip, mac_b, VTEP_B),
            None,
            count=5,
            wait=1,
        )
        res = check_neigh_vtep(leaf2, 100, ip, mac_a, INJ_IP)
        assert res is None, "the lower sequence took over: %s" % res
        reload_injector(tgen, [b])
        expect(check_injected, leaf2, 1)
        expect(check_neigh_vtep, leaf2, 100, ip, mac_b, VTEP_B)
        reload_injector(tgen, [a, b])
        expect(check_injected, leaf2, 2)
        expect(check_neigh_vtep, leaf2, 100, ip, mac_a, INJ_IP)
        reload_injector(tgen, [a])
        expect(check_injected, leaf2, 1)
        topotest.run_and_expect(
            lambda: check_neigh_vtep(leaf2, 100, ip, mac_a, INJ_IP) is not None,
            True,
            count=5,
            wait=1,
        )
        res = check_neigh_vtep(leaf2, 100, ip, mac_a, INJ_IP)
        assert res is None, "a withdrawal of the other binding took A out: %s" % res
        reload_injector(tgen, [])
        expect(check_injected, leaf2, 0)
        expect(check_neigh_vtep, leaf2, 100, ip, None, None)
    finally:
        stop_injector()


def test_vni_back_without_old_holds():
    """VNI 100 is configured in leaf2's bgpd. It leaves the kernel, its
    anycast set goes while it is away, and it comes back: bgpd no longer
    holds the set's MAC, so a peer's claim of the old address with another
    MAC is no longer reported to zebra nor counted."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other = "02:aa:00:00:00:5f"
    config(
        leaf2,
        "configure terminal\nrouter bgp 65000\n address-family l2vpn evpn\n  vni 100",
    )
    gw = VPLS.format(bd(100)) + "/irb/anycast[name='gw']"
    try:
        expect(check_peer, leaf2, 100, LEAF_LO["leaf1"])
        vni_map(leaf2, 100, add=False)
        edit_ok(leaf2, "delete", gw)
        vni_map(leaf2, 100)
        expect(check_type2, tgen.gears["spine"], leaf2, 100, absent=[(VMAC4, vip(100))])
        before = receive_state(leaf2, 100).get("irb-address", 0)
        inject(tgen, [route(other, vip(100))])
        # a bgpd still holding the MAC reports the claim right away
        topotest.run_and_expect(
            lambda: receive_state(leaf2, 100).get("irb-address", 0) > before,
            True,
            count=5,
            wait=1,
        )
        state = receive_state(leaf2, 100)
        assert state.get("irb-address", 0) == before, (
            "claim of an address of a set gone counted: %s" % state
        )
    finally:
        stop_injector()
        edit_ok(leaf2, "merge", ROOT, std_services("leaf2"))
        config(
            leaf2,
            "configure terminal\nrouter bgp 65000\n address-family l2vpn evpn\n  no vni 100",
        )
        expect(check_std, tgen, "leaf2", only_irb=True, count=60)


def test_peer_list_follows_more_than_909_held_addresses():
    """leaf2's anycast set holds 1000 IPv6 addresses with its IPv6 MAC, on
    macvlan gw100v6: more than one HOLD message carries (909 would fill
    16 KiB). A peer's claim of the last one with another MAC is reported."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other = "02:aa:00:00:00:61"
    addrs = ["2001:db8:100::%x" % (0x1000 + i) for i in range(1000)]
    add_macvlan(leaf2, "gw100v6", "vlan100", VMAC6)
    leaf2.cmd_raises(
        "ip -batch - <<'EOF'\n%s\nEOF"
        % "\n".join("addr add %s/128 dev gw100v6 nodad" % a for a in addrs)
    )
    try:
        # IPv6 anycast addresses need a unique IPv6 address on the SVI
        uip6 = unique_ip6("leaf2", 100)
        leaf2.cmd_raises("ip addr add %s/64 dev vlan100 nodad" % uip6)
        # 100 per edit, a merge adds them: more is too long for a vtysh line
        for i in range(0, len(addrs), 100):
            irb = irb_mode2("leaf2", 100, ipv6={"address": addrs[i : i + 100]})
            irb["unique"]["ipv6"] = {"address": [uip6 + "/64"]}
            edit_ok(leaf2, "merge", ROOT, services(vpls(100, irb)))
        inject(tgen, [route(other, addrs[-1])])

        def all_held():
            out = leaf2.vtysh_cmd("show evpn arp-cache vni 100 ip %s json" % addrs[-1])
            return None if VMAC6 in out else "%s not held: %s" % (addrs[-1], out)

        expect(all_held, count=60)

        def claim_reported():
            p = anycast_peers(leaf2, 100).get(INJ_IP, {})
            if other in p.get("other-mac", []):
                return None
            return "leaf2 bd100: peer %s is %s" % (INJ_IP, p)

        expect(claim_reported, count=60)
    finally:
        stop_injector()
        edit_ok(leaf2, "replace", ROOT, std_services("leaf2"))
        leaf2.run("ip link del gw100v6")
        leaf2.run("ip addr del %s/64 dev vlan100" % unique_ip6("leaf2", 100))
        expect(check_std, tgen, "leaf2", only_irb=True, count=60)


def test_restarted_zebra_makes_retained_static_mac_dynamic():
    """zebra -K: a peer's static MAC is in the kernel as zebra wrote it
    (sticky, no extern_learn). zebra goes, the peer's route becomes
    dynamic, zebra comes back gracefully: it takes the retained entry for
    its own and replaces it with a dynamic one."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:5c"
    inject(tgen, [route(mac, static=True)])
    expect(check_fdb_remote, leaf2, mac, 100, True)
    options = leaf2.net.daemons_options.get("zebra", "")
    try:
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        assert check_fdb_remote(leaf2, mac, 100, True) is None
        reload_injector(tgen, [route(mac, static=False)])
        expect(check_injected_paths, leaf2, INJ_RD % 100, {mac: False})
        leaf2.net.daemons_options["zebra"] = (options + " -K 60").strip()
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_fdb_remote, leaf2, mac, 100, False, count=90)
        expect(check_remote_mac, leaf2, 100, mac, True)
    finally:
        stop_injector()
        leaf2.net.daemons_options["zebra"] = options
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_std, tgen, "leaf2", only_irb=True, count=90)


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


def test_restarted_zebra_makes_a_static_entry_read_after_bgp_dynamic():
    """zebra -K, bgpd's route first: the kernel can answer zebra's read
    after zebra applied bgpd's dynamic route for the MAC, by a replace that
    keeps the earlier zebra's static (sticky) entry. Nothing outside zebra
    orders the read and the route, so the test holds the retained entry
    back from the read and hands it to zebra after the route, as the
    earlier zebra wrote it: zebra takes it for its own and replaces it with
    a dynamic one."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:70"
    retained = (
        "bridge fdb replace %s dev vxlan0 master self static sticky vlan 100 "
        "dst %s src_vni 100" % (mac, INJ_IP)
    )
    drop = [
        "bridge fdb del %s dev vxlan0 master vlan 100" % mac,
        "bridge fdb del %s dev vxlan0 self dst %s src_vni 100" % (mac, INJ_IP),
    ]
    inject(tgen, [route(mac, static=True)])
    expect(check_fdb_remote, leaf2, mac, 100, True)
    options = leaf2.net.daemons_options.get("zebra", "")
    try:
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        logger.info("retained: %s", fdb_rows(leaf2, mac))
        assert check_fdb_remote(leaf2, mac, 100, True) is None
        reload_injector(tgen, [route(mac, static=False)])
        expect(check_injected_paths, leaf2, INJ_RD % 100, {mac: False})
        for cmd in drop:
            leaf2.cmd_raises(cmd)
        assert not fdb_rows(leaf2, mac), fdb_rows(leaf2, mac)

        leaf2.net.daemons_options["zebra"] = (options + " -K 60").strip()
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_remote_mac, leaf2, 100, mac, True, count=90)
        expect(check_fdb_remote, leaf2, mac, 100, False)
        assert not gr_reads(leaf2, mac), gr_reads(leaf2, mac)

        leaf2.cmd_raises(retained)
        logger.info("handed to zebra: %s", fdb_rows(leaf2, mac))

        def read():
            if gr_reads(leaf2, mac):
                return None
            return "leaf2: zebra did not read the entry of %s as retained" % mac

        expect(read)
        expect(check_fdb_remote, leaf2, mac, 100, False)
        expect(check_remote_mac, leaf2, 100, mac, True)
    finally:
        stop_injector()
        leaf2.net.daemons_options["zebra"] = options
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        for cmd in drop:
            leaf2.run(cmd)
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_std, tgen, "leaf2", only_irb=True, count=90)


def fdb_entries(leaf, mac):
    "The bridge's entry of mac on vlan 100 and vxlan0's own entry (nhid)."
    out = json.loads(leaf.cmd_raises("bridge -j fdb show br bridge") or "[]")
    master = [e for e in out if e.get("mac") == mac and e.get("vlan") == 100]
    own = [e for e in out if e.get("mac") == mac and e.get("nhid")]
    return (master[0] if master else None), (own[0] if own else None)


def test_restarted_zebra_makes_retained_static_es_mac_dynamic():
    """zebra -K with an ES MAC: zebra wrote the peer's static route on
    leaf1's ES 2 through the ES's nexthop group, sticky. zebra goes, the
    route becomes dynamic, zebra comes back gracefully: the bridge's entry
    and vxlan0's own entry are dynamic, still through a nexthop group."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    reason = evpn_vxlan_dynamic_nh_fdb_reject(leaf2)
    if reason:
        pytest.skip(reason)
    ensure_es(tgen)
    mac = "02:aa:00:00:00:60"

    def entries(static):
        master, own = fdb_entries(leaf2, mac)
        if not master or not own:
            return "leaf2 %s: bridge entry %s, vxlan0 entry %s" % (mac, master, own)
        for e in (master, own):
            if ("sticky" in e.get("flags", [])) != static:
                return "leaf2 %s: %s, expected static %s" % (mac, e, static)
        return None

    inject(tgen, [dict(route(mac), esi=ESI[2])])
    expect(entries, True)
    options = leaf2.net.daemons_options.get("zebra", "")
    try:
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        assert entries(True) is None
        reload_injector(tgen, [dict(route(mac, static=False), esi=ESI[2])])
        expect(check_injected_paths, leaf2, INJ_RD % 100, {mac: False})
        leaf2.net.daemons_options["zebra"] = (options + " -K 60").strip()
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(entries, False, count=90)
    finally:
        stop_injector()
        leaf2.net.daemons_options["zebra"] = options
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_std, tgen, "leaf2", only_irb=True, count=90)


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


def test_inactive_es_mac_comes_back_with_its_host():
    """A peer's sync route on leaf2's ES 1 for a host MAC: zebra has the MAC
    local inactive and the bridge a static entry on the ES's port. The
    route goes, zebra drops the static flag past the hold time and writes
    the entry back as a dynamic one. It stays inactive, and the bridge
    tracks its activity, until the host sends: one frame and zebra has the
    MAC active, leaf2 advertises it itself."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2, spine = tgen.gears["leaf2"], tgen.gears["spine"]
    short_sync_hold(leaf2)
    host = "02:aa:00:00:00:65"
    try:
        inject(tgen, [dict(route(host, static=False), esi=ESI[1])])
        expect(check_sync_mac, leaf2, 100, host, True)
        stop_injector()
        expect(check_tracked_inactive, leaf2, "esbond", host)

        logger.info("frame: %s", leaf_python(leaf2, FRAME, host, "esp"))

        def active():
            m = zebra_mac(leaf2, 100, host) or {}
            if m.get("type") != "local" or m.get("localInactive"):
                return "leaf2 vni 100 %s: %s, expected local active" % (host, m)
            return None

        expect(active, count=30)
        expect(
            check_type2,
            spine,
            leaf2,
            100,
            present=[(host, None)],
            static=False,
            must_not=("ND:Proxy",),
            only_macs=[host],
        )
    finally:
        stop_injector()
        leaf2.run("bridge fdb del %s dev esbond master vlan 100" % host)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
