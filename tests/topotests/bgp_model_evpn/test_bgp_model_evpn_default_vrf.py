#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
EVPN in the default VRF with a model bgpd (r1: zebra, mgmtd, bgpd
--model): vrf default holds bridge domains and an IP-VRF of its own like
any tenant.

r1's vrf default has the IP-VRF in dc with the L3VNI 4000 (vxlan4000 in
the bridge br4000, the default VRF's L3 SVI) and IPv4 prefix routes, its
BGP originates 10.10.9.0/24 (network, a dummy device holds the subnet).
Its bridge domains are bd100 (br100 with 10.10.100.1/24, an SVI with
addresses in the default VRF, h1 behind it) and bd200 (br200, an SVI
without an address). The tenant RED (VRF RED) has bd300 on a VLAN-aware
bridge without a VLAN device: a bridge domain without an SVI.
Two tests take the tenant of a bridge domain away: it is layer 2 only.

r2 is a model VTEP too, the observer: vrf default with the IP-VRF of
the L3VNI 4000, the bridge domains of VNIs 200 and 300, and the RT-5
10.20.9.0/24 from its default instance. r1's routes are read in r2's EVPN table and its default tables
(BGP and zebra), r1's imports in r1's.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import re
import sys

import pytest
from lib import static_model
from lib import topotest
from lib.mgmt_edit import (
    edit_ok,
    edit_refused,
    edits_ok,
    vrf_entries,
    VRF_LIST,
    vrf_list_edits,
)
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from lib.vrf_types import typed

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
L3VPN_BLOCK = "frr-services:l3vpn"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
H1 = "10.10.100.11"
R1_NET = "10.10.9.0/24"
# the subnet of br100, bd100's SVI
BD100_NET = "10.10.100.0/24"
R2_NET = "10.20.9.0/24"
# r1's IP-VRF of the default VRF: auto RD router-id:L3VNI, auto RT AS:L3VNI
DEFAULT_RD = "10.0.0.1:4000"
L3_RT = "RT:65000:4000"

BASE_BGP = {
    "autonomous-system": 65000,
    "router-id": "10.0.0.1",
    "neighbor-defaults": {
        "timers": {"connect-retry": 1},
        "address-family": {
            "ipv4-unicast": {"admin-state": "disable"},
            "l2vpn-evpn": {"admin-state": "enable"},
        },
    },
    "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    "address-family": {"ipv4-unicast": {"network": [{"prefix": R1_NET}]}},
}

# the IP-VRF of vrf default in dc
DEFAULT_IPVRF = {
    "name": "dc",
    "evpn": {"l3vni": 4000, "ip-prefix-routes": {"ipv4": {"advertise": "enable"}}},
}


# the L3VNI of RED's IP-VRF where it has one (vxlan4001 in br4001, RED's L3 SVI)
RED_L3VNI = 4001

# a configured RD of a bridge domain that is r1's router-id:1, the index the
# first instance took when every instance took one at its creation
RD_ONE = {"ipv4": {"administrator": "10.0.0.1", "assigned-number": 1}}


def vpls(vni, rd=None):
    "The bridge domain bd<vni> in dc, with the RD rd where given."
    evpn = {"vni": vni}
    if rd:
        evpn["rd"] = rd
    return {"name": "bd%d" % vni, "domain": [{"name": "dc", "evpn": evpn}]}


def services(
    default_vnis=(100, 200),
    red_vnis=(300,),
    bgp=True,
    ipvrf=True,
    red_rd=None,
    unicast=False,
    red_ipvrf=False,
    node_evpn=None,
    domain_evpn=None,
    default_evpn=None,
    ipvrf_evpn=None,
    default_leak=None,
    red_bgp=None,
    default_last=False,
    no_tenant=(),
    subnets=(),
):
    """The domain dc, vrf default with the bridge domains of default_vnis,
    those of no_tenant left without a vrf, those of subnets with their
    subnets advertised, its BGP (bgp) and its IP-VRF (ipvrf), RED with those of red_vnis, each
    with the RD red_rd where given, and with the IP-VRF of the L3VNI
    RED_L3VNI where red_ipvrf. With unicast the session to r2 carries IPv4
    unicast as well. Where given: node_evpn is the node's evpn container,
    domain_evpn dc's, default_evpn vrf default's, ipvrf_evpn more leaves
    of the evpn of its IP-VRF, default_leak the vpn-leaking of its IPv4
    unicast, red_bgp RED's BGP. default_last puts vrf default after RED
    in the list."""
    default = {"name": "default"}
    vplss = []
    for vni in default_vnis or ():
        vplss.append(vpls(vni))
        if vni not in no_tenant:
            vplss[-1]["vrf"] = "default"
        if vni in subnets:
            evpn = vplss[-1]["domain"][0]["evpn"]
            evpn["advertise-subnet-prefix-route"] = "enable"
    if bgp:
        default["frr-bgp:bgp"] = dict(BASE_BGP)
    if bgp and unicast:
        default["frr-bgp:bgp"]["neighbor"] = [
            {
                "address": "192.168.1.2",
                "remote-as": 65000,
                "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
            }
        ]
    if bgp and default_leak:
        default["frr-bgp:bgp"]["address-family"] = {
            "ipv4-unicast": {
                "network": [{"prefix": R1_NET}],
                "vpn-leaking": default_leak,
            }
        }
    block = {}
    if default_evpn:
        block["evpn"] = default_evpn
    if ipvrf:
        evpn = dict(DEFAULT_IPVRF["evpn"])
        evpn.update(ipvrf_evpn or {})
        block["domain"] = [{"name": DEFAULT_IPVRF["name"], "evpn": evpn}]
    if block:
        default[L3VPN_BLOCK] = block
    red = {"name": "RED"}
    vplss += [dict(vpls(vni, red_rd), vrf="RED") for vni in red_vnis or ()]
    if red_ipvrf:
        red[L3VPN_BLOCK] = {"domain": [{"name": "dc", "evpn": {"l3vni": RED_L3VNI}}]}
    if red_bgp:
        red["frr-bgp:bgp"] = red_bgp
    domain = {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
    if domain_evpn:
        domain["evpn"] = domain_evpn
    tree = {
        VRF_LIST: [red, default] if default_last else [default, red],
        MODULE: {"domain": [domain], "vpls": vplss},
    }
    if node_evpn:
        tree[MODULE]["evpn"] = node_evpn
    return typed(tree)


def put(r1, tree):
    """The services and the vrf entries become those of tree, r1's static
    routes kept."""
    new = static_model.with_routes(r1, {VRF_LIST: tree[VRF_LIST]})[VRF_LIST]
    edits = vrf_list_edits(vrf_entries(r1), new)
    edits.append(("replace", ROOT, {MODULE: tree[MODULE]}))
    edits_ok(r1, edits)


def add_bridge_vni(router, vni, vrf=None, address=None):
    "A traditional VXLAN device for vni in a bridge br<vni> of its own."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    if vrf:
        router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    if address:
        router.cmd_raises("ip addr add %s dev br%d" % (address, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_svi_less_vni(router, vni):
    """vni in the VLAN-aware bridge br<vni> on VLAN vni, which has no VLAN
    device: zebra binds the VNI to no SVI."""
    router.cmd_raises("ip link add br%d type bridge vlan_filtering 1" % vni)
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("bridge vlan del vid 1 dev vxlan%d" % vni)
    router.cmd_raises("bridge vlan add vid %d dev vxlan%d pvid untagged" % (vni, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_vlan_vxlan(router, vni):
    """The VXLAN device of vni in the VLAN-aware bridge br<vni> on VLAN
    vni (add_svi_less_vni() made the bridge)."""
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("bridge vlan del vid 1 dev vxlan%d" % vni)
    router.cmd_raises("bridge vlan add vid %d dev vxlan%d pvid untagged" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_vlan_svi(router, vni):
    "The VLAN device vlan<vni> of VLAN vni on the bridge br<vni>: its SVI."
    router.cmd_raises("bridge vlan add vid %d dev br%d self" % (vni, vni))
    router.cmd_raises(
        "ip link add link br%d name vlan%d type vlan id %d" % (vni, vni, vni)
    )
    router.cmd_raises("ip link set vlan%d up" % vni)


def build_topo(tgen):
    "r1 and r2 on s1, h1 behind r1's br100."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h1", "%s/24" % H1, "via 10.10.100.1")
    switch = tgen.add_switch("s-h1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    for router in (r1, r2):
        # the L3VNI of the default VRF: its bridge is the L3 SVI
        add_bridge_vni(router, 4000)
        add_bridge_vni(router, 200)
    add_bridge_vni(r2, 300)
    add_bridge_vni(r1, RED_L3VNI, vrf="RED")
    add_bridge_vni(r1, 100, address="10.10.100.1/24")
    r1.cmd_raises("ip link set r1-eth1 master br100")
    r1.cmd_raises("ip link set r1-eth1 up")
    add_svi_less_vni(r1, 300)
    r1.cmd_raises("ip link add def9 type dummy")
    r1.cmd_raises("ip addr add 10.10.9.1/24 dev def9")
    r1.cmd_raises("ip link set def9 up")
    r1.load_frr_config(
        os.path.join(CWD, "default_vrf/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    r2.load_frr_config(
        os.path.join(CWD, "default_vrf/r2/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


#
# what the routers show
#


def show(router, cmd):
    "router's JSON answer to cmd, a dict."
    out = router.vtysh_cmd(cmd, isjson=True)
    assert isinstance(out, dict), "%s: %s answers %r" % (router.name, cmd, out)
    return out


def check_session(tgen):
    out = show(tgen.gears["r2"], "show bgp neighbors 192.168.1.1 json")
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def check_backend(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out and "zebra" in out else "backends: %s" % out


def rt5_rds_at_r2(tgen, net):
    """The RDs under which r2's EVPN table has an RT-5 of net (a.b.c.d/len)
    that is not r2's own, sorted; None where r2 shows no EVPN table."""
    out = show(tgen.gears["r2"], "show bgp l2vpn evpn route type prefix json")
    if "numPrefix" not in out:
        return None
    address, length = net.split("/")
    rds = []
    for rd, entry in out.items():
        if not isinstance(entry, dict) or rd.startswith(LO["r2"] + ":"):
            continue
        if any(
            p.startswith("[5]") and "[%s]:[%s]" % (length, address) in p for p in entry
        ):
            rds.append(rd)
    return sorted(rds)


def rt5_at_r2(tgen, net, want):
    "A check: r1's RT-5 of net is at r2 under exactly the RDs want."

    def check():
        got = rt5_rds_at_r2(tgen, net)
        if got is None:
            return "r2 shows no EVPN table"
        return None if got == sorted(want) else "RT-5 of %s under %s" % (net, got)

    return check


def ecoms_of(node):
    "The extended community strings anywhere in node."
    got = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "extendedCommunity" and isinstance(value, dict):
                got.append(value.get("string", ""))
            else:
                got += ecoms_of(value)
    elif isinstance(node, list):
        for value in node:
            got += ecoms_of(value)
    return got


def nlri_fields(prefix):
    "The bracketed fields of an EVPN route key: [2]:[0]:[48]:[mac]... a list."
    return re.findall(r"\[([^\]]*)\]", prefix)


def selected_path_at_r2(tgen, kind, rd, fields):
    """The one path r2 selects, in its EVPN table under the RD rd, of the
    route of type kind (macip, prefix) whose key has exactly the bracketed
    fields fields; None where it selects none. The detailed show: only it
    gives a path's labels and its selection as an object."""
    out = show(tgen.gears["r2"], "show bgp l2vpn evpn route detail type %s json" % kind)
    assert "numPrefix" in out, "r2 shows no EVPN table: %s" % out
    entry = out.get(rd)
    if not isinstance(entry, dict):
        return None
    for prefix, route in entry.items():
        if nlri_fields(prefix) == fields:
            best = [
                path
                for paths in route.get("paths", [])
                for path in paths
                if isinstance(path.get("bestpath"), dict)
                and path["bestpath"].get("overall")
            ]
            return best[0] if len(best) == 1 else None
    return None


def h1_mac(tgen):
    "The MAC of h1's interface with the address H1."
    h1 = tgen.gears["h1"]
    words = h1.cmd_raises("ip -o -4 addr show to %s" % H1).split()
    assert len(words) > 1, "h1 has no interface with %s" % H1
    ifname = words[1]
    mac = h1.cmd_raises("cat /sys/class/net/%s/address" % ifname).strip().lower()
    assert re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac), "h1's MAC: %r" % mac
    return mac


def h1_path_at_r2(tgen):
    """The one path r2 selects of r1's MAC/IP route of h1's MAC and address
    in its EVPN table, under r1's RD of VNI 100; None where it selects none."""
    fields = ["2", "0", "48", h1_mac(tgen), "32", H1]
    return selected_path_at_r2(tgen, "macip", "10.0.0.1:100", fields)


def h1_symmetric_at_r2(tgen, symmetric):
    """A check: the path r2 selects of r1's MAC/IP route of h1 carries,
    all on that path, the RT of the L3VNI, r1's Router's MAC (that of its
    IP-VRF) and the L3VNI as its second label where symmetric, and none of
    the three where not."""

    def check():
        path = h1_path_at_r2(tgen)
        if path is None:
            return "r2 selects no MAC/IP route of %s from r1" % H1
        ecoms = path.get("extendedCommunity", {}).get("string", "").split()
        rmacs = [ecom for ecom in ecoms if ecom.startswith("Rmac:")]
        labels = path.get("vni", "").split("/")
        if symmetric:
            ipvrf = show(tgen.gears["r1"], "show bgp l2vpn evpn vni 4000 json")
            if "rmac" not in ipvrf:
                return "r1 shows no Router's MAC of its IP-VRF: %s" % ipvrf
            ok = (
                L3_RT in ecoms
                and rmacs == ["Rmac:%s" % ipvrf["rmac"]]
                and labels == ["100", "4000"]
            )
        else:
            ok = L3_RT not in ecoms and not rmacs and labels == ["100"]
        if ok:
            return None
        return "h1 at r2: communities %s, labels %s" % (ecoms, labels)

    return check


# the static route each router has to the other's loopback: zebra's table
# answered where it shows it
ANCHOR = {"r1": "10.0.0.2/32", "r2": "10.0.0.1/32"}


def bgp_installed(router, prefix, nexthop, present=True):
    """A check: router's default BGP instance has prefix and its zebra the
    BGP route of it installed in the default VRF via nexthop, or neither
    of both. Each table must answer."""

    def check():
        bgp = show(router, "show bgp ipv4 unicast json")
        rib = show(router, "show ip route json")
        if "routes" not in bgp or ANCHOR[router.name] not in rib:
            return "%s answers no table: BGP %s, zebra %s" % (router.name, bgp, rib)
        paths = bgp["routes"].get(prefix, [])
        routes = [
            r
            for r in rib.get(prefix, [])
            if r.get("protocol") == "bgp"
            and r.get("installed")
            and any(nh.get("ip") == nexthop for nh in r.get("nexthops", []))
        ]
        if present and paths and routes:
            return None
        if not present and not paths and not rib.get(prefix):
            return None
        return "%s %s: BGP %s, zebra %s" % (router.name, prefix, paths, rib.get(prefix))

    return check


def h1_speaks(tgen):
    "h1 talks to r1's SVI, r1's kernel and zebra learn its neighbor entry."
    tgen.gears["h1"].run("ping -c 1 -W 1 10.10.100.1")


def l3vni_at_r1(r1, present=True):
    """A check: r1's zebra runs the L3VNI 4000 of the default VRF, up, and
    r1's bgpd holds it in the default instance as the IP-VRF of vrf entry
    default with its auto RD; or zebra runs no L3VNI and no instance of
    bgpd holds one."""

    def check():
        if not present:
            zebra = show(r1, "show evpn json")
            bgp = show(r1, "show bgp vrfs json")
            if "numL3Vnis" not in zebra or "vrfs" not in bgp:
                return "r1 answers no table: zebra %s, bgpd %s" % (zebra, bgp)
            held = {n: v.get("l3vni") for n, v in bgp["vrfs"].items() if v.get("l3vni")}
            if zebra["numL3Vnis"] or held:
                return "r1: zebra %s L3VNIs, bgpd %s" % (zebra["numL3Vnis"], held)
            return None
        zebra = show(r1, "show evpn vni 4000 json")
        bgp = show(r1, "show bgp l2vpn evpn vni 4000 json")
        want_zebra = {"vni": 4000, "type": "L3", "tenantVrf": "default", "state": "Up"}
        want_bgp = {
            "vni": "4000",
            "type": "L3",
            "inKernel": "True",
            "rd": DEFAULT_RD,
            "modelL3vpn": "default",
            "modelReason": "none",
        }
        return topotest.json_cmp(zebra, want_zebra) or topotest.json_cmp(bgp, want_bgp)

    return check


def default_instance_at_r1(r1, present):
    "A check: bgpd runs the default instance, or not."

    def check():
        bgp = show(r1, "show bgp vrfs json")
        if "vrfs" not in bgp:
            return "bgpd answers no instance list: %s" % bgp
        has = "default" in bgp["vrfs"]
        return None if has == present else "the default instance: %s" % has

    return check


def session_down(tgen):
    "A check: r2's session to r1 is not established."
    out = show(tgen.gears["r2"], "show bgp neighbors 192.168.1.1 json")
    state = out.get("192.168.1.1", {}).get("bgpState")
    if state is None:
        return "r2 shows no neighbor 192.168.1.1: %s" % out
    return None if state != "Established" else "r2 to r1 established"


def l2vnis_of_l3vni(r1, want, l3vni=4000):
    """A check: r1's zebra and r1's bgpd run the L3VNI l3vni and link
    exactly the L2VNIs want to it."""

    def check():
        zebra = show(r1, "show evpn vni %d json" % l3vni)
        bgp = show(r1, "show bgp l2vpn evpn vni %d json" % l3vni)
        if zebra.get("type") != "L3" or bgp.get("type") != "L3":
            return "r1 runs no L3VNI %d: zebra %s, bgpd %s" % (l3vni, zebra, bgp)
        got = (sorted(zebra.get("l2Vnis", [])), sorted(bgp.get("l2Vnis", [])))
        if got == (sorted(want), sorted(want)):
            return None
        return "L2VNIs of %d: zebra %s, bgpd %s, not %s" % (l3vni, got[0], got[1], want)

    return check


def vni_at_r1(r1, vni, vrf, svi=None):
    """A check: r1's zebra binds vni into vrf (with svi where given) and
    r1's bgpd publishes it (live, no reason)."""

    def check():
        want = {"vni": vni, "type": "L2", "tenantVrf": vrf}
        if svi:
            want["sviInterface"] = svi
        diff = topotest.json_cmp(show(r1, "show evpn vni %d json" % vni), want)
        if diff:
            return diff
        return topotest.json_cmp(
            show(r1, "show bgp l2vpn evpn vni %d json" % vni),
            {"inKernel": "True", "modelReason": "none"},
        )

    return check


def r1_vtep_at_r2(tgen, vni, present=True):
    "A check: r2's zebra has r1 as a remote VTEP of vni (r1's RT-3), or not."

    def check():
        out = show(tgen.gears["r2"], "show evpn vni %d json" % vni)
        assert out.get("vni") == vni, "r2 has no VNI %d: %s" % (vni, out)
        vteps = [v.get("ip") for v in out.get("remoteVteps", [])]
        if (LO["r1"] in vteps) == present:
            return None
        return "VNI %d at r2: remote VTEPs %s" % (vni, vteps)

    return check


def default_vrf_whole(tgen):
    """Everything vrf default holds, at r1 and at r2: the L3VNI, the RT-5
    in both directions, h1 symmetric, both bridge domains."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_session(tgen), "no session")
    expect(l3vni_at_r1(r1), "the L3VNI of vrf default at r1")
    expect(rt5_at_r2(tgen, R1_NET, [DEFAULT_RD]), "r1's RT-5 at r2")
    expect(bgp_installed(tgen.gears["r2"], R1_NET, LO["r1"]), "r1's RT-5 in r2's RIB")
    expect(bgp_installed(r1, R2_NET, LO["r2"]), "r2's RT-5 in r1's RIB")

    def h1_symmetric():
        h1_speaks(tgen)
        return h1_symmetric_at_r2(tgen, True)()

    expect(h1_symmetric, "h1 symmetric at r2")
    expect(bgp_installed(tgen.gears["r2"], H1 + "/32", LO["r1"]), "h1 in r2's RIB")
    expect(vni_at_r1(r1, 100, "default", "br100"), "bd100 at r1")
    expect(vni_at_r1(r1, 200, "default", "br200"), "bd200 at r1")
    expect(r1_vtep_at_r2(tgen, 200), "r1 as a VTEP of VNI 200 at r2")
    expect(l2vnis_of_l3vni(r1, [100, 200]), "the L2VNIs of the default L3VNI")


#
# the tests
#


def test_l3vpn_default_with_evpn(tgen):
    """The whole tree: the IP-VRF of vrf default is published in the
    default instance under its auto RD, its RT-5 reaches r2's default VRF
    and r2's reaches r1's, h1 goes out symmetric (the L3VNI's RT and
    Router's MAC) and r2 installs its host route, bd200 without a host is at
    r2, and both bridge domains link to the default L3VNI in zebra and
    bgpd."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_backend(r1), "bgpd or zebra is no backend")
    put(r1, services())
    default_vrf_whole(tgen)


def test_bridge_domain_without_svi_links_to_no_ip_vrf(tgen):
    """RED's bd300 has no SVI: zebra reports it in the default VRF, it is
    published, and neither zebra nor bgpd links it to the L3VNI of the
    default VRF, which is not its vrf entry's."""
    r1 = tgen.gears["r1"]
    expect(
        lambda: topotest.json_cmp(
            show(r1, "show bgp l2vpn evpn vni 300 json"),
            {"inKernel": "True", "modelReason": "none"},
        ),
        "bd300 not published",
    )
    expect(l2vnis_of_l3vni(r1, [100, 200]), "bd300 linked to the default L3VNI")


def test_bridge_domain_moves_between_default_and_a_tenant(tgen):
    """bd200 moves to RED in one commit, after its bridge moved into VRF
    RED, and RED gets an IP-VRF: zebra binds bd200 into RED, bgpd publishes
    it there, it leaves the default L3VNI for RED's, and r2 keeps r1 as its
    VTEP. RED's bd300 has no SVI and links to neither. Back to default the
    same way, the commit first: it is back in the default L3VNI."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link set br200 master RED")
    put(r1, services(default_vnis=(100,), red_vnis=(200, 300), red_ipvrf=True))
    expect(vni_at_r1(r1, 200, "RED", "br200"), "bd200 in RED")
    expect(l2vnis_of_l3vni(r1, [100]), "bd200 still in the default L3VNI")
    expect(l2vnis_of_l3vni(r1, [200], RED_L3VNI), "the L2VNIs of RED's L3VNI")
    expect(r1_vtep_at_r2(tgen, 200), "r1 as a VTEP of VNI 200 at r2 in RED")
    put(r1, services())
    r1.cmd_raises("ip link set br200 nomaster")
    r1.cmd_raises("ip link set br200 up")
    expect(vni_at_r1(r1, 200, "default", "br200"), "bd200 back in default")
    expect(l2vnis_of_l3vni(r1, [100, 200]), "bd200 not back in the default L3VNI")
    expect(r1_vtep_at_r2(tgen, 200), "r1 as a VTEP of VNI 200 at r2 in default")


def vni_away_at_r1(r1, vni):
    """A check: r1's zebra runs no VNI vni and r1's bgpd has it not live;
    both show their VNI 100."""

    def check():
        zebra = show(r1, "show evpn vni json")
        bgp = show(r1, "show bgp l2vpn evpn vni json")
        if "100" not in zebra or "100" not in bgp:
            return "r1 shows no VNI list: zebra %s, bgpd %s" % (zebra, bgp)
        live = bgp.get(str(vni), {}).get("inKernel")
        if str(vni) in zebra or live == "True":
            return "VNI %d at r1: zebra %s, bgpd live %s" % (
                vni,
                zebra.get(str(vni)),
                live,
            )
        return None

    return check


def vni_without_svi_at_r1(r1, vni):
    """A check: r1's zebra binds vni into the default VRF without an SVI,
    and r1's bgpd publishes it (live, no reason)."""

    def check():
        zebra = show(r1, "show evpn vni %d json" % vni)
        if zebra.get("vni") != vni or "sviInterface" in zebra:
            return "VNI %d at r1's zebra: %s" % (vni, zebra)
        return vni_at_r1(r1, vni, "default")()

    return check


def test_svi_of_a_bridge_domain_goes_and_returns(tgen):
    """bd500 of vrf default is on a VLAN-aware bridge whose VLAN device
    vlan500 is its SVI: it links to the default L3VNI. Its VXLAN device
    goes, then its SVI, and the device comes back without the SVI: bd500
    is L2 only, published and linked to no L3VNI, in zebra and in bgpd.
    The SVI back: linked again."""
    r1 = tgen.gears["r1"]
    add_svi_less_vni(r1, 500)
    add_vlan_svi(r1, 500)
    put(r1, services(default_vnis=(100, 200, 500)))
    expect(vni_at_r1(r1, 500, "default", "vlan500"), "bd500 with its SVI")
    expect(l2vnis_of_l3vni(r1, [100, 200, 500]), "bd500 not linked through its SVI")
    r1.cmd_raises("ip link del vxlan500")
    expect(vni_away_at_r1(r1, 500), "bd500 without its VXLAN device")
    r1.cmd_raises("ip link del vlan500")
    add_vlan_vxlan(r1, 500)
    expect(vni_without_svi_at_r1(r1, 500), "bd500 back without its SVI")
    expect(l2vnis_of_l3vni(r1, [100, 200]), "bd500 linked without an SVI")
    add_vlan_svi(r1, 500)
    expect(vni_at_r1(r1, 500, "default", "vlan500"), "bd500 with its SVI again")
    expect(l2vnis_of_l3vni(r1, [100, 200, 500]), "bd500 not linked again")
    put(r1, services())
    for dev in ("vlan500", "vxlan500", "br500"):
        r1.cmd_raises("ip link del %s" % dev)
    default_vrf_whole(tgen)


def bd300_published(r1, reason):
    """A check: r1's bgpd shows RED's bd300 with the model reason reason,
    live where it has none."""

    def check():
        want = {"modelReason": reason}
        if reason == "none":
            want["inKernel"] = "True"
        return topotest.json_cmp(show(r1, "show bgp l2vpn evpn vni 300 json"), want)

    return check


def test_tenant_bridge_domain_with_its_svi_in_the_default_vrf(tgen):
    """RED's bd300 gets the VLAN device vlan300 as its SVI, which is in the
    default VRF: bgpd keeps bd300 unpublished for the wrong VRF, and
    neither zebra nor bgpd links it to the default L3VNI, the L3VNI of
    another vrf entry; also not where the default L3VNI comes after the SVI.
    The SVI gone: bd300 is published again."""
    r1 = tgen.gears["r1"]
    add_vlan_svi(r1, 300)
    expect(bd300_published(r1, "wrong VRF"), "bd300 with its SVI in the default VRF")
    expect(l2vnis_of_l3vni(r1, [100, 200]), "bd300 linked to the default L3VNI")
    put(r1, services(ipvrf=False))
    expect(l3vni_at_r1(r1, present=False), "the L3VNI stays at r1")
    put(r1, services())
    expect(l3vni_at_r1(r1), "the default L3VNI back")
    expect(l2vnis_of_l3vni(r1, [100, 200]), "bd300 linked to the L3VNI that came")
    r1.cmd_raises("ip link del vlan300")
    r1.cmd_raises("bridge vlan del vid 300 dev br300 self")
    expect(bd300_published(r1, "none"), "bd300 without the SVI")
    default_vrf_whole(tgen)


def test_l3vni_of_default_removed_and_added(tgen):
    """The IP-VRF of vrf default removed: zebra and bgpd drop the L3VNI,
    r2 loses r1's RT-5 and h1's host route, h1 goes out without the L3
    attributes, r1 loses r2's RT-5. Added again: all of it is back."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    put(r1, services(ipvrf=False))
    expect(l3vni_at_r1(r1, present=False), "the L3VNI stays at r1")
    expect(rt5_at_r2(tgen, R1_NET, []), "r1's RT-5 stays at r2")
    expect(bgp_installed(r2, R1_NET, LO["r1"], False), "r1's RT-5 in r2's RIB")
    expect(bgp_installed(r1, R2_NET, LO["r2"], False), "r2's RT-5 in r1's RIB")

    def h1_asymmetric():
        h1_speaks(tgen)
        return h1_symmetric_at_r2(tgen, False)()

    expect(h1_asymmetric, "h1 symmetric at r2 without the L3VNI")
    expect(bgp_installed(r2, H1 + "/32", LO["r1"], False), "h1 in r2's RIB")
    put(r1, services())
    default_vrf_whole(tgen)


def default_pip_is(r1, want):
    "A check: r1's bgpd shows advertisePip want for the default instance."

    def check():
        out = show(r1, "show bgp vrf default vni json")
        if out.get("type") != "L3":
            return "no answer of r1's bgpd: %s" % out
        got = out.get("advertisePip")
        return None if got == want else "advertisePip of the default instance: %s" % got

    return check


def test_advertise_pip_of_default_without_ip_vrf(tgen):
    """The default instance shows the primary IP advertised as vrf entry
    default leaves it unset, with and without its IP-VRF and after any
    history: after the IP-VRF went, at a start of bgpd without it, and with
    it again."""
    r1 = tgen.gears["r1"]
    expect(default_pip_is(r1, "Enabled"), "with the IP-VRF")
    put(r1, services(ipvrf=False))
    expect(l3vni_at_r1(r1, present=False), "the L3VNI stays at r1")
    expect(default_pip_is(r1, "Enabled"), "after the IP-VRF went")
    r1.net.killRouterDaemons(["bgpd"])
    expect(lambda: session_down(tgen), "the session stays with bgpd stopped")
    error = r1.net.startRouterDaemons(["bgpd"])
    assert not error, "starting bgpd: %s" % error
    expect(lambda: check_backend(r1), "bgpd is no backend again", count=90)
    expect(lambda: check_session(tgen), "no session after the restart", count=90)
    expect(default_pip_is(r1, "Enabled"), "at a start without the IP-VRF")
    put(r1, services())
    expect(default_pip_is(r1, "Enabled"), "with the IP-VRF again")
    default_vrf_whole(tgen)


def test_default_bgp_ended_while_its_ip_vrf_is_published(tgen):
    """One commit removes the BGP and the IP-VRF of vrf default while
    the IP-VRF is published: bgpd unpublishes it before the default
    instance ends, zebra drops the L3VNI, r2 has nothing of r1. The tree
    put back: all of it is back."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    put(r1, services(bgp=False, ipvrf=False))
    expect(default_instance_at_r1(r1, False), "the default instance stays")
    expect(lambda: session_down(tgen), "the session stays")
    expect(l3vni_at_r1(r1, present=False), "the L3VNI stays at r1")
    expect(rt5_at_r2(tgen, R1_NET, []), "r1's RT-5 stays at r2")
    expect(bgp_installed(r2, R1_NET, LO["r1"], False), "r1's RT-5 in r2's RIB")
    expect(bgp_installed(r2, H1 + "/32", LO["r1"], False), "h1 in r2's RIB")
    put(r1, services())
    expect(default_instance_at_r1(r1, True), "no default instance again")
    default_vrf_whole(tgen)


def test_zebra_restarted(tgen):
    """zebra restarted alone: it takes the tree from mgmtd again, the
    L3VNI of the default VRF comes back, bgpd publishes it again and r2
    holds what it held."""
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    error = r1.net.startRouterDaemons(["zebra"])
    assert not error, "starting zebra: %s" % error
    expect(lambda: check_backend(r1), "zebra is no backend again", count=120)
    default_vrf_whole(tgen)


def zebra_l2vnis_of_l3vni(r1, want, l3vni=4000):
    """A check: r1's zebra runs the L3VNI l3vni and links exactly the
    L2VNIs want to it."""

    def check():
        zebra = show(r1, "show evpn vni %d json" % l3vni)
        if zebra.get("type") != "L3":
            return "r1's zebra runs no L3VNI %d: %s" % (l3vni, zebra)
        got = sorted(zebra.get("l2Vnis", []))
        return None if got == sorted(want) else "L2VNIs of %d: %s" % (l3vni, got)

    return check


def bd100_layer_2_only(tgen):
    """bd100 is live with br100 in the default VRF, r2 has r1's RT-3 of its
    VNI (r2 has no VNI 100 itself) and h1's MAC/IP route, and it is routed
    nowhere: in no member list of zebra, its subnet not at r2.

    Of the default L3VNI only zebra's list is asserted, not bgpd's list nor
    the labels of h1's route: bgpd takes the tenant from the VRF of zebra's
    VNI message, which is the SVI's."""
    r1 = tgen.gears["r1"]
    expect(vni_at_r1(r1, 100, "default", "br100"), "bd100 at r1")

    def rt3():
        rds = rt3_rds_of_vni_at_r2(tgen, 100)
        return None if rds == ["10.0.0.1:100"] else "RT-3 of VNI 100: %s" % rds

    expect(rt3, "r1's RT-3 of VNI 100 at r2")

    def h1_route():
        h1_speaks(tgen)
        return None if h1_path_at_r2(tgen) else "r2 selects no MAC/IP route of h1"

    expect(h1_route, "h1 at r2")
    expect(zebra_l2vnis_of_l3vni(r1, [200]), "bd100 without a tenant is routed")
    expect(rt5_at_r2(tgen, BD100_NET, []), "bd100's subnet at r2 without a tenant")


def bd100_routed_with_its_subnet(tgen):
    "bd100 is a member of the default L3VNI and r2 has its subnet's RT-5."
    r1 = tgen.gears["r1"]
    expect(vni_at_r1(r1, 100, "default", "br100"), "bd100 at r1")
    expect(l2vnis_of_l3vni(r1, [100, 200]), "bd100 in the default L3VNI")
    expect(rt5_at_r2(tgen, BD100_NET, [DEFAULT_RD]), "bd100's subnet at r2")


SUBNET_NO_VRF = (
    "advertise-subnet-prefix-route needs vrf: "
    "the subnets are IP prefix routes of the tenant VRF."
)


def test_bridge_domain_loses_its_tenant(tgen):
    """bd100 of vrf default advertises its subnet: a member of the default
    L3VNI, r2 has the RT-5. Its vrf alone cannot go while the setting is
    on: refused, nothing changes. Both gone in one commit: bd100 is layer 2
    only, although its SVI stays in the default VRF, also after a restart
    of zebra. Both back: routed again."""
    r1 = tgen.gears["r1"]
    put(r1, services(subnets=(100,)))
    bd100_routed_with_its_subnet(tgen)
    edit_refused(
        r1,
        "remove",
        ROOT + "/vpls[name='bd100']/vrf",
        None,
        SUBNET_NO_VRF,
        ROOT,
        unchanged=lambda: bd100_routed_with_its_subnet(tgen),
    )
    put(r1, services(no_tenant=(100,)))
    bd100_layer_2_only(tgen)
    r1.net.killRouterDaemons(["zebra"])
    error = r1.net.startRouterDaemons(["zebra"])
    assert not error, "starting zebra: %s" % error
    expect(lambda: check_backend(r1), "zebra is no backend again", count=120)
    expect(l3vni_at_r1(r1), "the L3VNI of vrf default after zebra's restart")
    bd100_layer_2_only(tgen)
    put(r1, services(subnets=(100,)))
    bd100_routed_with_its_subnet(tgen)
    put(r1, services())
    expect(rt5_at_r2(tgen, BD100_NET, []), "bd100's subnet stays at r2")
    default_vrf_whole(tgen)


def test_bridge_domain_loses_its_tenant_before_its_svi_moves(tgen):
    """bd200 of RED loses its vrf while its SVI stays in VRF RED: bgpd
    withdraws the VNI for the wrong VRF, r2 loses r1 as its VTEP, and no
    L3VNI of zebra has it. The SVI moves to the default VRF: published
    again, and routed nowhere."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link set br200 master RED")
    put(r1, services(default_vnis=(100,), red_vnis=(200, 300), red_ipvrf=True))
    expect(vni_at_r1(r1, 200, "RED", "br200"), "bd200 in RED")
    expect(l2vnis_of_l3vni(r1, [200], RED_L3VNI), "the L2VNIs of RED's L3VNI")
    expect(r1_vtep_at_r2(tgen, 200), "r1 as a VTEP of VNI 200 at r2 in RED")
    put(r1, services(no_tenant=(200,), red_ipvrf=True))
    expect(
        lambda: topotest.json_cmp(
            show(r1, "show bgp l2vpn evpn vni 200 json"),
            {"modelReason": "wrong VRF"},
        ),
        "bd200 without a tenant, its SVI in RED",
    )
    expect(r1_vtep_at_r2(tgen, 200, present=False), "r1 as a VTEP of VNI 200 at r2")
    expect(zebra_l2vnis_of_l3vni(r1, [], RED_L3VNI), "bd200 still in RED's L3VNI")
    expect(zebra_l2vnis_of_l3vni(r1, [100]), "bd200 in the default L3VNI")
    r1.cmd_raises("ip link set br200 nomaster")
    r1.cmd_raises("ip link set br200 up")
    expect(vni_at_r1(r1, 200, "default", "br200"), "bd200 with its SVI in default")
    expect(r1_vtep_at_r2(tgen, 200), "r1 as a VTEP of VNI 200 at r2 again")
    expect(zebra_l2vnis_of_l3vni(r1, [100]), "bd200 without a tenant is routed")
    put(r1, services())
    default_vrf_whole(tgen)


def rt3_rds_of_vni_at_r2(tgen, vni):
    """The RDs under which r2's EVPN table has an RT-3 of r1 with the route
    target of vni (r1's auto RT AS:VNI), sorted; None where r2 shows no
    EVPN table."""
    out = show(tgen.gears["r2"], "show bgp l2vpn evpn route type multicast json")
    if "numPrefix" not in out:
        return None
    rt = "RT:65000:%d" % vni
    rds = set()
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        for prefix, route in entry.items():
            fields = nlri_fields(prefix)
            if (
                fields[:1] == ["3"]
                and fields[-1:] == [LO["r1"]]
                and any(rt in ecom.split() for ecom in ecoms_of(route))
            ):
                rds.add(rd)
    return sorted(rds)


# bd300's automatic RD: router-id:VNI
BD300_RD = "10.0.0.1:300"


def bd300_rd(tgen, rd):
    """A check: bd300 publishes under rd: bgpd shows it live with no reason
    (no RD conflict), and r2 has r1's RT-3 of VNI 300 under rd and under no
    other RD."""
    r1 = tgen.gears["r1"]

    def check():
        diff = topotest.json_cmp(
            show(r1, "show bgp l2vpn evpn vni 300 json"),
            {"inKernel": "True", "modelReason": "none", "rd": rd},
        )
        if diff:
            return diff
        rds = rt3_rds_of_vni_at_r2(tgen, 300)
        if rds != [rd]:
            return "r1's RT-3 of VNI 300 at r2 under %s, not %s" % (rds, rd)
        return None

    return check


def test_router_id_rd_beside_the_default_instance(tgen):
    """A later commit gives bd300 the RD 10.0.0.1:1 (router-id:1) while the
    default instance runs: no instance holds an RD index it derives
    nothing from, so bd300 claims index 1 and publishes under it, and the
    same after a restart of bgpd. Then the RD goes again."""
    r1 = tgen.gears["r1"]
    expect(bd300_rd(tgen, BD300_RD), "bd300 under its automatic RD first")
    put(r1, services(red_rd=RD_ONE))
    expect(bd300_rd(tgen, "10.0.0.1:1"), "bd300 under 10.0.0.1:1, live")
    r1.net.killRouterDaemons(["bgpd"])
    expect(lambda: session_down(tgen), "the session stays with bgpd stopped")
    error = r1.net.startRouterDaemons(["bgpd"])
    assert not error, "starting bgpd: %s" % error
    expect(lambda: check_backend(r1), "bgpd is no backend again", count=90)
    expect(lambda: check_session(tgen), "no session after the restart", count=90)
    expect(bd300_rd(tgen, "10.0.0.1:1"), "bd300 under 10.0.0.1:1 after the restart")
    put(r1, services())
    expect(bd300_rd(tgen, BD300_RD), "bd300 back under its automatic RD")
    default_vrf_whole(tgen)


# An address on r1's and r2's subnet that no node holds: r1's zebra resolves
# it over the connected subnet, no MAC/IP route resolves it as a gateway IP.
GW_IP = "192.168.1.3"
# r2's static route over GW_IP that goes out as an RT-5 with the gateway IP
# GW_IP (r2 advertises its IP prefix routes with the gateway IP)
GWIP_NET = "10.40.9.0/24"
# r2's static route over GW_IP that goes out over IPv4 unicast only, with the
# next hop GW_IP
VIA_GW_NET = "10.30.9.0/24"


def r2_static(r2, net, present):
    "r2's static route of net over GW_IP, or none."
    static_model.config(
        r2,
        "configure terminal\n%sip route %s %s\n"
        % ("" if present else "no ", net, GW_IP),
    )


def plist_match(name):
    "A match-condition of the IPv4 prefix-list name."
    return {
        "condition": "frr-route-map:ipv4-prefix-list",
        "rmap-match-condition": {"list-name": name},
    }


def gateway_ip_policy():
    "The edits of r2's prefix-lists and route-maps of r2_gateway_ip()."
    gw_nets = [
        {"sequence": 5, "action": "permit", "ipv4-prefix": GWIP_NET},
        {"sequence": 10, "action": "permit", "ipv4-prefix": VIA_GW_NET},
    ]
    via_gw = [{"sequence": 5, "action": "permit", "ipv4-prefix": VIA_GW_NET}]
    next_hop = {
        "action": "frr-route-map:ipv4-next-hop",
        "rmap-set-action": {"ipv4-address": GW_IP},
    }
    maps = [
        {
            "name": "GW_NETS",
            "entry": [
                {
                    "sequence": 10,
                    "action": "permit",
                    "match-condition": [plist_match("GW_NETS")],
                }
            ],
        },
        {
            "name": "NO_VIA_GW",
            "entry": [
                {
                    "sequence": 10,
                    "action": "deny",
                    "match-condition": [plist_match("VIA_GW")],
                },
                {"sequence": 20, "action": "permit"},
            ],
        },
        {
            "name": "VIA_GW",
            "entry": [
                {
                    "sequence": 10,
                    "action": "permit",
                    "match-condition": [plist_match("VIA_GW")],
                    "set-action": [next_hop],
                }
            ],
        },
    ]
    plists = [
        {"type": "ipv4", "name": "GW_NETS", "entry": gw_nets},
        {"type": "ipv4", "name": "VIA_GW", "entry": via_gw},
    ]
    return [
        ("merge", "/frr-filter:lib", {"frr-filter:lib": {"prefix-list": plists}}),
        ("merge", "/frr-route-map:lib", {"frr-route-map:lib": {"route-map": maps}}),
    ]


def r2_gateway_ip(r2, on):
    """r2 redistributes its static routes of GWIP_NET and VIA_GW_NET into its
    default instance, advertises its IP prefix routes with the gateway IP
    except VIA_GW_NET, and sends r1 VIA_GW_NET over IPv4 unicast with the
    next hop GW_IP; or none of it."""
    r2_bgp = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
    r2_ipv4 = "/frr-vrf:vrf[name='default']/frr-services:l3vpn/domain[name='dc']/evpn/ip-prefix-routes/ipv4"
    if on:
        bgp = {
            "frr-bgp:bgp": {
                "address-family": {
                    "ipv4-unicast": {
                        "redistribute": [{"protocol": "static", "route-map": "GW_NETS"}]
                    }
                },
                "neighbor": [
                    {
                        "address": "192.168.1.1",
                        "address-family": {
                            "ipv4-unicast": {
                                "admin-state": "enable",
                                "export-route-map": "VIA_GW",
                            }
                        },
                    }
                ],
            }
        }
        ipv4 = {"ipv4": {"gateway-ip": "enable", "export-route-map": "NO_VIA_GW"}}
        edits_ok(
            r2,
            gateway_ip_policy() + [("merge", r2_bgp, bgp), ("merge", r2_ipv4, ipv4)],
        )
        return
    neighbor_af = (
        r2_bgp + "/neighbor[address='192.168.1.1']/address-family/ipv4-unicast"
    )
    edits_ok(
        r2,
        [
            ("delete", r2_ipv4 + "/export-route-map", None),
            ("delete", r2_ipv4 + "/gateway-ip", None),
            ("delete", neighbor_af + "/export-route-map", None),
            ("delete", neighbor_af + "/admin-state", None),
            (
                "delete",
                r2_bgp + "/address-family/ipv4-unicast/redistribute[protocol='static']",
                None,
            ),
        ]
        + [
            ("delete", "/frr-route-map:lib/route-map[name='%s']" % name, None)
            for name in ("VIA_GW", "NO_VIA_GW", "GW_NETS")
        ]
        + [
            (
                "delete",
                "/frr-filter:lib/prefix-list[type='ipv4'][name='%s']" % name,
                None,
            )
            for name in ("VIA_GW", "GW_NETS")
        ],
    )


def gw_ip_routes_at_r1(r1, gwip, via_gw):
    """A check, of one look at r1's tables: the RT-5 of GWIP_NET with the
    gateway IP GW_IP is in r1's default BGP table and not valid, zebra
    without a route of it (gwip), or neither is there; and VIA_GW_NET is
    valid, selected and installed via GW_IP (via_gw), or BGP and zebra have
    none of it. Each table must answer."""

    def check():
        bgp = show(r1, "show bgp ipv4 unicast json")
        rib = show(r1, "show ip route json")
        if "routes" not in bgp or ANCHOR["r1"] not in rib:
            return "r1 answers no table: BGP %s, zebra %s" % (bgp, rib)
        rt5 = bgp["routes"].get(GWIP_NET, [])
        if gwip and (not rt5 or any(p.get("valid") for p in rt5) or GWIP_NET in rib):
            return "the RT-5 of %s: BGP %s, zebra %s" % (
                GWIP_NET,
                rt5,
                rib.get(GWIP_NET),
            )
        if not gwip and (rt5 or GWIP_NET in rib):
            return "the RT-5 of %s stays: BGP %s, zebra %s" % (
                GWIP_NET,
                rt5,
                rib.get(GWIP_NET),
            )
        paths = bgp["routes"].get(VIA_GW_NET, [])
        installed = [
            r
            for r in rib.get(VIA_GW_NET, [])
            if r.get("protocol") == "bgp"
            and r.get("installed")
            and any(nh.get("ip") == GW_IP for nh in r.get("nexthops", []))
        ]
        best = [p for p in paths if p.get("valid") and p.get("bestpath")]
        if via_gw and not (best and installed):
            return "%s: BGP %s, zebra %s" % (VIA_GW_NET, paths, rib.get(VIA_GW_NET))
        if not via_gw and (paths or VIA_GW_NET in rib):
            return "%s stays: BGP %s, zebra %s" % (
                VIA_GW_NET,
                paths,
                rib.get(VIA_GW_NET),
            )
        return None

    return check


def strict_json(router, cmd):
    "router's answer to cmd, which must be a JSON object."
    out = router.vtysh_cmd(cmd)
    try:
        data = json.loads(out)
    except ValueError as error:
        raise AssertionError(
            "%s: %s is no JSON (%s):\n%s" % (router.name, cmd, error, out)
        )
    assert isinstance(data, dict), "%s: %s answers %r" % (router.name, cmd, data)
    return data


def gw_ip_entries_at_r1(r1):
    """A check: r1's next hop cache has two entries of GW_IP, each under a
    key of its own in both forms of `show bgp nexthop json`: the ordinary
    next hop under the address, valid and complete, and the gateway IP of
    the RT-5, which no MAC/IP route resolves, under "GW_IP evpn-gateway-ip".
    """
    gateway = GW_IP + " evpn-gateway-ip"

    def check():
        for cmd in ("show bgp nexthop json", "show bgp nexthop %s json" % GW_IP):
            table = strict_json(r1, cmd).get("ipv4")
            if not isinstance(table, dict):
                return "%s: no ipv4 table" % cmd
            plain, gw = table.get(GW_IP), table.get(gateway)
            if not plain or not plain.get("valid") or not plain.get("complete"):
                return "%s: the next hop %s: %s" % (cmd, GW_IP, table)
            if plain.get("isEvpnGatewayIp"):
                return "%s: the next hop %s is a gateway: %s" % (cmd, GW_IP, table)
            if not gw or not gw.get("isEvpnGatewayIp") or gw.get("complete"):
                return "%s: the gateway IP %s: %s" % (cmd, GW_IP, table)
        return None

    return check


def test_gateway_ip_and_next_hop_of_one_address(tgen):
    """r2 sends the RT-5 of GWIP_NET with the gateway IP GW_IP, which r1's
    connected subnet reaches and no MAC/IP route resolves, and VIA_GW_NET
    over IPv4 unicast with the next hop GW_IP. r1 tracks the two kinds
    apart: the RT-5 is not valid and VIA_GW_NET is installed, with the RT-5
    first and with VIA_GW_NET first, and VIA_GW_NET stays when the RT-5
    goes."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2_gateway_ip(r2, True)
    r2_static(r2, GWIP_NET, True)
    expect(gw_ip_routes_at_r1(r1, True, False), "the RT-5 with the gateway IP first")
    put(r1, services(unicast=True))
    r2_static(r2, VIA_GW_NET, True)
    expect(gw_ip_routes_at_r1(r1, True, True), "the next hop after the gateway IP")
    expect(gw_ip_entries_at_r1(r1), "the two entries of the gateway's address")
    r2_static(r2, GWIP_NET, False)
    expect(gw_ip_routes_at_r1(r1, False, True), "the next hop without the gateway IP")
    r2_static(r2, GWIP_NET, True)
    expect(gw_ip_routes_at_r1(r1, True, True), "the gateway IP after the next hop")
    r2_static(r2, GWIP_NET, False)
    r2_static(r2, VIA_GW_NET, False)
    r2_gateway_ip(r2, False)
    put(r1, services())
    expect(gw_ip_routes_at_r1(r1, False, False), "r2's routes stay at r1")
    default_vrf_whole(tgen)


TOP = "/frr-bgp:bgp"
GR = TOP + "/all-instances/graceful-restart"


def selected_at(router, prefix, nexthop):
    """A check: router's default BGP instance has a valid best path of
    prefix and its zebra the BGP route of it installed via nexthop. A path
    that waits for its selection is no best path."""

    def check():
        bgp = show(router, "show bgp ipv4 unicast json")
        rib = show(router, "show ip route json")
        if "routes" not in bgp or ANCHOR[router.name] not in rib:
            return "%s answers no table: BGP %s, zebra %s" % (router.name, bgp, rib)
        paths = bgp["routes"].get(prefix, [])
        best = [p for p in paths if p.get("valid") and p.get("bestpath")]
        routes = [
            r
            for r in rib.get(prefix, [])
            if r.get("protocol") == "bgp"
            and r.get("installed")
            and any(nh.get("ip") == nexthop for nh in r.get("nexthops", []))
        ]
        if best and routes:
            return None
        return "%s %s: BGP %s, zebra %s" % (router.name, prefix, paths, rib.get(prefix))

    return check


def test_graceful_restart_of_bgpd(tgen):
    """bgpd restarts as a graceful restarter. Its session to r2 carries
    EVPN only, so IPv4 unicast ends its wait at once, and r2's RT-5 is
    imported into the default VRF while EVPN still waits for r2's
    End-of-RIB: the end of EVPN's wait selects it in the default instance,
    which is the EVPN instance and an IP-VRF."""
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        TOP,
        {"frr-bgp:bgp": {"all-instances": {"graceful-restart": {"mode": "restarter"}}}},
    )
    expect(lambda: check_session(tgen), "no session as a restarter", count=90)
    expect(selected_at(r1, R2_NET, LO["r2"]), "r2's RT-5 before the restart")
    r1.net.killRouterDaemons(["bgpd"])
    expect(lambda: session_down(tgen), "the session stays with bgpd stopped")
    error = r1.net.startRouterDaemons(["bgpd"])
    assert not error, "starting bgpd: %s" % error
    expect(lambda: check_backend(r1), "bgpd is no backend again", count=90)
    expect(lambda: check_session(tgen), "no session after the restart", count=90)
    expect(
        selected_at(r1, R2_NET, LO["r2"]), "r2's RT-5 not selected after the restart"
    )
    edit_ok(r1, "remove", GR)
    default_vrf_whole(tgen)


def restart_bgpd(tgen):
    """r1's bgpd stopped, the session seen down at r2, bgpd started again:
    it takes the tree from mgmtd and the session is back."""
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd"])
    expect(lambda: session_down(tgen), "the session stays with bgpd stopped")
    error = r1.net.startRouterDaemons(["bgpd"])
    assert not error, "starting bgpd: %s" % error
    expect(lambda: check_backend(r1), "bgpd is no backend again", count=90)
    expect(lambda: check_session(tgen), "no session after the restart", count=90)


def l3vni_route_at_r2(tgen, prefix, nexthop, present=True):
    """A check: r2's default BGP instance has prefix and its zebra the BGP
    route of it installed in the default VRF via nexthop on br4000, r2's
    SVI of the L3VNI 4000; or neither has prefix. Each table must
    answer."""
    r2 = tgen.gears["r2"]

    def check():
        bgp = show(r2, "show bgp ipv4 unicast json")
        rib = show(r2, "show ip route json")
        if "routes" not in bgp or ANCHOR["r2"] not in rib:
            return "r2 answers no table: BGP %s, zebra %s" % (bgp, rib)
        paths = bgp["routes"].get(prefix, [])
        routes = [
            r
            for r in rib.get(prefix, [])
            if r.get("protocol") == "bgp"
            and r.get("installed")
            and any(
                nh.get("ip") == nexthop and nh.get("interfaceName") == "br4000"
                for nh in r.get("nexthops", [])
            )
        ]
        if present and paths and routes:
            return None
        if not present and not paths and not rib.get(prefix):
            return None
        return "r2 %s: BGP %s, zebra %s" % (prefix, paths, rib.get(prefix))

    return check


#
# rt2-irb-model send of vrf default
#


def rt2(send):
    "An evpn container with rt2-irb-model send."
    return {"rt2-irb-model": {"send": send}}


def rt2_tree(level, send, ipvrf_send=None):
    """services() with rt2-irb-model send at level: node, domain, tenant
    (vrf default's evpn) or ip-vrf (the evpn of its IP-VRF); with
    ipvrf_send also at the IP-VRF, which is over the others."""
    kwargs = {}
    ipvrf = {}
    if level == "node":
        kwargs["node_evpn"] = rt2(send)
    elif level == "domain":
        kwargs["domain_evpn"] = rt2(send)
    elif level == "tenant":
        kwargs["default_evpn"] = rt2(send)
    else:
        ipvrf.update(rt2(send))
    if ipvrf_send:
        ipvrf.update(rt2(ipvrf_send))
    if ipvrf:
        kwargs["ipvrf_evpn"] = ipvrf
    return services(**kwargs)


def vni_filter_is(r1, symmetric):
    """A check: r1's bgpd shows the default instance holding the L3VNI 4000
    with the filter none (symmetric) or prefix-routes-only."""

    def check():
        out = show(r1, "show bgp vrf default vni json")
        if out.get("type") != "L3" or out.get("vni") != "4000":
            return "r1's default instance holds no L3VNI 4000: %s" % out
        want = "none" if symmetric else "prefix-routes-only"
        got = out.get("vniFilter")
        return None if got == want else "vniFilter %s, not %s" % (got, want)

    return check


def rt2_is(tgen, symmetric, what):
    """h1's MAC/IP route at r2 symmetric (the L3VNI label, its RT and r1's
    Router's MAC on the selected path) or without any of the three, r1's
    default instance with the matching filter, r2's zebra with h1's host
    route through the L3VNI or none, and r1's RT-5 in r2's default VRF
    through the L3VNI in both cases."""
    r1 = tgen.gears["r1"]

    def form():
        h1_speaks(tgen)
        return h1_symmetric_at_r2(tgen, symmetric)()

    expect(form, "%s: h1's MAC/IP route at r2" % what)
    expect(vni_filter_is(r1, symmetric), "%s: the filter at r1" % what)
    expect(
        l3vni_route_at_r2(tgen, H1 + "/32", LO["r1"], symmetric),
        "%s: h1's host route at r2" % what,
    )
    expect(l3vni_route_at_r2(tgen, R1_NET, LO["r1"]), "%s: r1's RT-5 at r2" % what)


@pytest.mark.parametrize("level", ["node", "domain", "tenant", "ip-vrf"])
def test_rt2_irb_model_of_default(tgen, level):
    """rt2-irb-model send for vrf default, set at level on the live
    bridge domain bd100 with h1: unset, symmetric; asymmetric-only, h1's
    MAC/IP route without the L3 attributes and r2 without its host route,
    the RT-5 unchanged; prefer-symmetric, symmetric again; asymmetric-only
    again; below prefer-symmetric at the IP-VRF (not at level ip-vrf),
    symmetric; asymmetric-only once more, then unset: symmetric."""
    r1 = tgen.gears["r1"]
    try:
        put(r1, services())
        rt2_is(tgen, True, "unset")
        put(r1, rt2_tree(level, "asymmetric-only"))
        rt2_is(tgen, False, "asymmetric-only at the %s" % level)
        put(r1, rt2_tree(level, "prefer-symmetric"))
        rt2_is(tgen, True, "prefer-symmetric at the %s" % level)
        put(r1, rt2_tree(level, "asymmetric-only"))
        rt2_is(tgen, False, "asymmetric-only at the %s again" % level)
        if level != "ip-vrf":
            put(r1, rt2_tree(level, "asymmetric-only", "prefer-symmetric"))
            rt2_is(tgen, True, "the IP-VRF over the %s" % level)
            put(r1, rt2_tree(level, "asymmetric-only"))
            rt2_is(tgen, False, "the IP-VRF's value gone over the %s" % level)
        put(r1, services())
        rt2_is(tgen, True, "unset again")
    finally:
        put(r1, services())
    default_vrf_whole(tgen)


def test_rt2_asymmetric_only_of_default_at_a_start(tgen):
    """vrf default with rt2-irb-model send asymmetric-only, bgpd
    restarted: the IP-VRF is published with it, h1's MAC/IP route goes out
    without the L3 attributes from the start. Unset: symmetric."""
    r1 = tgen.gears["r1"]
    try:
        put(r1, rt2_tree("tenant", "asymmetric-only"))
        rt2_is(tgen, False, "asymmetric-only")
        restart_bgpd(tgen)
        expect(l3vni_at_r1(r1), "the L3VNI of vrf default after the restart")
        rt2_is(tgen, False, "asymmetric-only after the restart")
        put(r1, services())
        rt2_is(tgen, True, "unset after the restart")
    finally:
        put(r1, services())
    default_vrf_whole(tgen)


#
# advertise-primary-ip of the IP-VRF of vrf default
#

# The anycast VTEP address of the default VRF's VNIs while the primary IP
# is tested: r1's tunnel source on lo, which r2 reaches by a static route,
# and the anycast (VRR) MAC of the macvlan br4000-v0 on the L3VNI's SVI.
ANYCAST = "10.0.0.100"
VRR_MAC = "00:00:5e:00:01:10"
# the VNIs of r1's default VRF, each with vxlan<vni> in br<vni>
DEFAULT_VRF_VNIS = (4000, 100, 200)


def tunnel_source(r1, local):
    """r1's VXLAN devices of the default VRF made again with the tunnel
    source local, each in its bridge, whose MAC is held so that it does
    not follow its ports."""
    for vni in DEFAULT_VRF_VNIS:
        mac = r1.cmd_raises("cat /sys/class/net/br%d/address" % vni).strip()
        r1.cmd_raises("ip link set br%d address %s" % (vni, mac))
        r1.cmd("ip link del vxlan%d" % vni)
        r1.cmd_raises(
            "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
            % (vni, vni, local)
        )
        r1.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
        r1.cmd_raises("ip link set vxlan%d up" % vni)


def anycast_vtep(tgen, on):
    """r1's VNIs of the default VRF on the anycast VTEP address with the
    anycast MAC on br4000, and r2's route to that address; or all of it
    back to the fixture's: tunnel source 10.0.0.1, no macvlan."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    if on:
        r1.cmd_raises("ip addr add %s/32 dev lo" % ANYCAST)
        static_model.config(
            r2, "configure terminal\nip route %s/32 192.168.1.1\n" % ANYCAST
        )
        tunnel_source(r1, ANYCAST)
        r1.cmd_raises(
            "ip link add link br4000 name br4000-v0 type macvlan mode private"
        )
        r1.cmd_raises("ip link set dev br4000-v0 address %s" % VRR_MAC)
        r1.cmd_raises("ip link set dev br4000-v0 up")
        return
    r1.cmd("ip link del br4000-v0")
    tunnel_source(r1, LO["r1"])
    r1.cmd("ip addr del %s/32 dev lo" % ANYCAST)
    route = "ip route %s/32 192.168.1.1" % ANYCAST
    static_model.config(r2, "configure terminal\nno %s\n" % route)


def svi_mac(r1):
    "The MAC of br4000, r1's SVI of the L3VNI: the primary MAC unset."
    return r1.cmd_raises("cat /sys/class/net/br4000/address").strip()


def default_pip_state(r1, enabled):
    """A check: r1's bgpd shows the default instance's IP-VRF with the
    primary IP advertised (enabled) or not, the anycast tunnel source and
    MAC, and the primary pair 10.0.0.1 (the router ID) and br4000's MAC."""

    def check():
        out = show(r1, "show bgp vrf default vni json")
        want = {
            "type": "L3",
            "vni": "4000",
            "advertisePip": "Enabled" if enabled else "Disabled",
            "originatorIp": ANYCAST,
            "rmac": VRR_MAC,
            "sysIP": LO["r1"],
            "sysMac": svi_mac(r1),
        }
        return topotest.json_cmp(out, want)

    return check


def path_form(path):
    "The next hops and the Router's MAC communities of a path."
    ecoms = path.get("extendedCommunity", {}).get("string", "").split()
    return (
        [nh.get("ip") for nh in path.get("nexthops", [])],
        [ecom for ecom in ecoms if ecom.startswith("Rmac:")],
    )


def rt5_form_at_r2(tgen, nexthop, rmac):
    """A check: the path r2 selects of r1's RT-5 of R1_NET under r1's RD
    of the IP-VRF carries the next hop nexthop and the Router's MAC rmac
    (None: br4000's MAC of the moment)."""
    r1 = tgen.gears["r1"]
    address, length = R1_NET.split("/")

    def check():
        path = selected_path_at_r2(
            tgen, "prefix", DEFAULT_RD, ["5", "0", length, address]
        )
        if path is None:
            return "r2 selects no RT-5 of %s from r1" % R1_NET
        want = ([nexthop], ["Rmac:%s" % (rmac or svi_mac(r1))])
        got = path_form(path)
        return None if got == want else "RT-5 of %s: %s, not %s" % (R1_NET, got, want)

    return check


def h1_anycast_at_r2(tgen):
    """A check: the path r2 selects of r1's MAC/IP route of h1 carries the
    L3VNI label, the anycast VTEP address as next hop and the anycast MAC
    as Router's MAC, whatever the primary IP says."""

    def check():
        h1_speaks(tgen)
        path = h1_path_at_r2(tgen)
        if path is None:
            return "r2 selects no MAC/IP route of %s from r1" % H1
        got = (path.get("vni"), path_form(path))
        want = ("100/4000", ([ANYCAST], ["Rmac:%s" % VRR_MAC]))
        return None if got == want else "h1 at r2: %s, not %s" % (got, want)

    return check


def pip_is(tgen, enabled, what):
    """The default instance's IP-VRF with the primary IP advertised
    (enabled) or not, as r1 shows it, as r2 receives its RT-5 (the router
    ID and br4000's MAC, or the anycast address and MAC) and installs it,
    and h1's symmetric MAC/IP route on the anycast pair either way."""
    r1 = tgen.gears["r1"]
    nexthop = LO["r1"] if enabled else ANYCAST
    expect(default_pip_state(r1, enabled), "%s: r1's IP-VRF" % what)
    expect(
        rt5_form_at_r2(tgen, nexthop, None if enabled else VRR_MAC),
        "%s: r1's RT-5 at r2" % what,
    )
    expect(l3vni_route_at_r2(tgen, R1_NET, nexthop), "%s: R1_NET in r2's RIB" % what)
    expect(h1_anycast_at_r2(tgen), "%s: h1's MAC/IP route at r2" % what)
    expect(l3vni_route_at_r2(tgen, H1 + "/32", ANYCAST), "%s: h1 in r2's RIB" % what)


def pip(advertise):
    "The evpn leaves of the IP-VRF with advertise-primary-ip advertise."
    return {"advertise-primary-ip": {"advertise": advertise}}


def test_advertise_primary_ip_of_default(tgen):
    """The VNIs of the default VRF on an anycast VTEP address, the anycast
    MAC on the L3VNI's SVI. advertise-primary-ip of vrf default's
    IP-VRF: unset, r1's RT-5 at r2 with the router ID and br4000's MAC;
    disable, with the anycast address and MAC; enable, the router ID
    again; disable again; at a start of bgpd with disable, the same;
    unset, the router ID. h1's symmetric MAC/IP route carries the anycast
    pair in every state. The fixture's tunnel source back at the end."""
    r1 = tgen.gears["r1"]
    try:
        put(r1, services())
        anycast_vtep(tgen, True)
        pip_is(tgen, True, "unset")
        put(r1, services(ipvrf_evpn=pip("disable")))
        pip_is(tgen, False, "disable")
        put(r1, services(ipvrf_evpn=pip("enable")))
        pip_is(tgen, True, "enable")
        put(r1, services(ipvrf_evpn=pip("disable")))
        pip_is(tgen, False, "disable again")
        restart_bgpd(tgen)
        pip_is(tgen, False, "disable at a start")
        put(r1, services())
        pip_is(tgen, True, "unset again")
    finally:
        put(r1, services())
        anycast_vtep(tgen, False)
    default_vrf_whole(tgen)


#
# the order of the vrf entry list
#

# the RD of the default instance's IPv4 routes that RED imports
LEAK_RD = {"as2": {"administrator": 65000, "assigned-number": 9}}


def instances_at_r1(r1, want):
    "A check: bgpd runs exactly the instances want (names)."

    def check():
        bgp = show(r1, "show bgp vrfs json")
        if "vrfs" not in bgp:
            return "bgpd answers no instance list: %s" % bgp
        got = sorted(bgp["vrfs"])
        return None if got == sorted(want) else "instances %s, not %s" % (got, want)

    return check


def red_imports_default(r1):
    """A check: RED's BGP instance (AS 65000) has R1_NET of the default
    instance, valid and selected, and bgpd gave zebra the route for RED's
    table. Whether zebra can install it is not this check's matter: the
    next hop of a network of the default VRF is its own."""

    def check():
        bgp = show(r1, "show bgp vrf RED ipv4 unicast json")
        rib = show(r1, "show ip route vrf RED json")
        if "routes" not in bgp:
            return "RED answers no BGP table: %s" % bgp
        if bgp.get("localAS") != 65000:
            return "RED's AS: %s" % bgp.get("localAS")
        best = [
            p
            for p in bgp["routes"].get(R1_NET, [])
            if p.get("valid") and p.get("bestpath")
        ]
        routes = [r for r in rib.get(R1_NET, []) if r.get("protocol") == "bgp"]
        if best and routes:
            return None
        return "RED %s: BGP %s, zebra %s" % (
            R1_NET,
            bgp["routes"].get(R1_NET),
            rib.get(R1_NET),
        )

    return check


def test_default_last_in_the_l3vpn_list(tgen):
    """bgpd without any instance; one commit gives vrf default and RED
    their BGP, with default after RED in the list (RED's key also sorts
    before it) and RED importing default's IPv4 routes: the default
    instance is made first, RED has R1_NET. The same after a restart of
    bgpd, which takes the tree as mgmtd holds it."""
    r1 = tgen.gears["r1"]
    tree = services(
        default_leak={"export-route-distinguisher": LEAK_RD},
        red_bgp={
            "address-family": {
                "ipv4-unicast": {
                    "vpn-leaking": {"import-from-instance": [{"instance": "default"}]}
                }
            }
        },
        default_last=True,
    )
    try:
        put(r1, services(bgp=False, ipvrf=False))
        expect(instances_at_r1(r1, []), "an instance stays")
        put(r1, tree)
        expect(instances_at_r1(r1, ["default", "RED"]), "the instances")
        expect(red_imports_default(r1), "RED's import of default in one commit")
        restart_bgpd(tgen)
        expect(instances_at_r1(r1, ["default", "RED"]), "the instances at a start")
        expect(red_imports_default(r1), "RED's import of default at a start")
    finally:
        put(r1, services())
    expect(instances_at_r1(r1, ["default"]), "RED's instance stays")
    default_vrf_whole(tgen)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
