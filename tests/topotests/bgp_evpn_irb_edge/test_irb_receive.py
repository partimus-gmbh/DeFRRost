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
only: an independent implementation encodes what FRR never sends. The last test makes t10 an EVPN VRF (L3VNI 4000) on leaf2 for the
router MAC check of the VRF import.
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
from lib import topotest
from lib.topogen import get_topogen

from irb_edge_common import (
    config,
    HOSTS,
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
    add_svi,
    mode2_devices,
    ping,
    start,
    std_routes,
    std_services,
    unique_ip,
    unique_mac,
    vip,
    vni_map,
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
    tgen.gears["leaf2"].vtysh_multicmd(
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
        )
    )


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


def inject(tgen, routes):
    """(Re)start ExaBGP with routes, wait until leaf2 accepted all of them.
    Stopping the old one withdraws its routes."""
    stop_injector()
    leaf2 = tgen.gears["leaf2"]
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


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
