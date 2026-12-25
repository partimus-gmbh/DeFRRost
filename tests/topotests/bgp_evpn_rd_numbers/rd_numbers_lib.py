# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the tests of this directory share: r1's devices, the edits of an RD,
and r1's EVPN routes in the table of a router by RD and kind.
"""

import json

from lib import topotest
from lib.mgmt_edit import config, vrf_xpath

SERVICES = "/frr-services:services"
BGP = vrf_xpath("default", "/frr-bgp:bgp")
SYS_MAC = "44:38:39:ff:ff:01"


def esi(number):
    "The type 3 ESI of hostbond<number>."
    return "03:%s:00:00:%02x" % (SYS_MAC, number)


#
# devices
#


def add_vrf(router, name, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (name, table))
    router.cmd_raises("ip link set %s up" % name)


def add_vni(router, vni, vrf, local=None):
    """The VXLAN device vxlan<vni> in the bridge br<vni> of its own in vrf,
    with the tunnel address local (None: none)."""
    source = "local %s" % local if local else ""
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 %s nolearning"
        % (vni, vni, source)
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


def del_vni(router, vni):
    router.cmd_raises("ip link del vxlan%d" % vni)
    router.cmd_raises("ip link del br%d" % vni)


def add_subnet(router, name, vrf, address):
    "A dummy device in vrf with address: a connected subnet of the VRF."
    router.cmd_raises("ip link add %s type dummy" % name)
    router.cmd_raises("ip link set %s master %s" % (name, vrf))
    router.cmd_raises("ip addr add %s dev %s" % (address, name))
    router.cmd_raises("ip link set %s up" % name)


def add_segment(router, number, bridge):
    "The bond hostbond<number> over the port eth<number>, a port of bridge."
    bond, port = "hostbond%d" % number, "%s-eth%d" % (router.name, number)
    router.cmd_raises("ip link add %s type bond mode active-backup" % bond)
    router.cmd_raises("ip link set %s down" % port)
    router.cmd_raises("ip link set %s master %s" % (port, bond))
    router.cmd_raises("ip link set %s master %s" % (bond, bridge))
    router.cmd_raises("ip link set %s up" % bond)
    router.cmd_raises("ip link set %s up" % port)


#
# edits
#


def rd_index(number):
    return {"auto-index": number}


def rd_ipv4(address, number):
    return {"ipv4": {"administrator": address, "assigned-number": number}}


def bd_rd(vni, rd, had=False):
    """The edits that give the bridge domain bd<vni> the RD rd (None:
    automatic). had: it has one now."""
    path = SERVICES + "/vpls[name='bd%d']/domain[name='dc']/evpn/rd" % vni
    edits = [("delete", path, None)] if had else []
    if rd:
        entry = {"name": "bd%d" % vni, "domain": [{"name": "dc", "evpn": {"rd": rd}}]}
        edits.append(("merge", SERVICES, {"frr-services:services": {"vpls": [entry]}}))
    return edits


def ipvrf_rd(vrf, rd, had=False):
    "The same for the IP-VRF of vrf."
    path = "/frr-services:l3vpn/domain[name='dc']/evpn/rd"
    edits = [("delete", vrf_xpath(vrf, path), None)] if had else []
    if rd:
        block = {"domain": [{"name": "dc", "evpn": {"rd": rd}}]}
        entry = {"name": vrf, "frr-services:l3vpn": block}
        edits.append(("merge", vrf_xpath(vrf), {"frr-vrf:vrf": [entry]}))
    return edits


def router_id(address):
    return ("merge", BGP, {"frr-bgp:bgp": {"router-id": address}})


def segment_of(router, number, on):
    """Make hostbond<number> a segment, or end the segment. The interface's
    segment is no part of the model-driven configuration."""
    lines = ["es-id %d" % number, "es-sys-mac %s" % SYS_MAC]
    no = "" if on else "no "
    text = "".join("%sevpn mh %s\n" % (no, line) for line in lines)
    config(router, "configure terminal\ninterface hostbond%d\n%s" % (number, text))


def domain(**leaves):
    entry = dict(leaves, name="dc")
    return ("merge", SERVICES, {"frr-services:services": {"domain": [entry]}})


#
# what the routers show
#


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def show(router, cmd):
    "The JSON of cmd at router, None where the reply is none."
    try:
        return json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None


def rds_by_kind(router, own="10.0.0.2"):
    """The RDs of the EVPN routes in router's table by route: {"imet":
    [RDs], "prefix <net>": [RDs], "es <esi>": [RDs], "ead-es <esi>": [RDs]},
    without the RDs of the address own. None where bgpd did not answer."""
    out = show(router, "show bgp l2vpn evpn route json")
    if not isinstance(out, dict) or "numPrefix" not in out:
        return None
    found = {}
    for rd, routes in out.items():
        if not isinstance(routes, dict) or rd.startswith(own + ":"):
            continue
        for route in routes:
            parts = route.strip("[]").split("]:[")
            if parts[0] == "3":
                kind = "imet"
            elif parts[0] == "5":
                kind = "prefix %s" % parts[3]
            elif parts[0] == "4":
                kind = "es %s" % parts[1]
            elif parts[0] == "1" and parts[1] == "4294967295":
                kind = "ead-es %s" % parts[2]
            else:
                continue
            found.setdefault(kind, []).append(rd)
    return {kind: sorted(rds) for kind, rds in found.items()}


def has_rd(router, kind, rd):
    "A check: router's table has the route kind under rd."

    def check():
        got = rds_by_kind(router)
        if got is None:
            return "no answer of %s's bgpd" % router.name
        return None if rd in got.get(kind, []) else got

    return check


def segment_under(router, number, other_than=None):
    """A check: router's table has the ES route of hostbond<number> under one
    RD and an EAD per ES route under it, and that RD is not other_than."""

    def check():
        got = rds_by_kind(router)
        if got is None:
            return "no answer of %s's bgpd" % router.name
        rds = got.get("es " + esi(number), [])
        if len(rds) != 1 or rds[0] not in got.get("ead-es " + esi(number), []):
            return got
        return got if rds[0] == other_than else None

    return check


def no_rd_of(router, address):
    "A check: router's table has no route under an RD of address."

    def check():
        got = rds_by_kind(router)
        if got is None:
            return "no answer of %s's bgpd" % router.name
        old = {
            kind: [rd for rd in rds if rd.startswith(address + ":")]
            for kind, rds in got.items()
        }
        old = {kind: rds for kind, rds in old.items() if rds}
        return old or None

    return check


def fragments(r1, number):
    "The fragments of hostbond<number> at r1, [] without the segment."
    for segment in show(r1, "show bgp l2vpn evpn es detail json") or []:
        if segment.get("esi") == esi(number):
            return segment.get("fragments", [])
    return []


def fragment_rds(r1, number):
    "The RDs of the fragments of hostbond<number> at r1, [] without the segment."
    return [f.get("rd") for f in fragments(r1, number)]


def fragment_starts(r1, number):
    "The numbers where the RDs of these fragments start."
    return [f.get("rdNumberStart") for f in fragments(r1, number)]


def session(router, peer, up=True):
    "A check: router's session with peer is Established, or is not."

    def check():
        out = show(router, "show bgp neighbors %s json" % peer) or {}
        state = out.get(peer, {}).get("bgpState")
        return None if (state == "Established") == up else "session %s" % state

    return check


def r2_session(router, peer, up):
    "The edit that takes r2's neighbor peer down, or up again."
    state = "enable" if up else "disable"
    neighbor = {"address": peer, "admin-state": state}
    return ("merge", BGP, {"frr-bgp:bgp": {"neighbor": [neighbor]}})
