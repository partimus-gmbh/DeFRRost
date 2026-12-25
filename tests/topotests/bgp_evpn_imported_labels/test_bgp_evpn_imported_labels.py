#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The label (the VNI) of an EVPN route that a VRF or a bridge domain imported,
when an UPDATE changes the label of the route.

    [r1] r1-eth0 --- inj-eth0 [inj]

r1 is a VTEP with one VXLAN device (vxlan48, VLAN to VNI mapping on the
bridge br_default): VNI 100 on VLAN 10 is the bridge domain bd100 of the VRF
tenant, whose L3VNI is 1000 (SVI vlan100). inj runs ExaBGP 6, an iBGP
neighbor of r1. It sends UPDATE messages built here octet by octet
(lib/exabgp6_evpn.py, the .raw file), so one message holds one change of a
route and nothing withdraws the route in between.

RFC 4271 9.1: a route with the same key replaces the one before. The label
is no part of the key of a MAC/IP route (RFC 7432 7.2) or of an IP Prefix
route (RFC 9136 3.1), so an UPDATE with another label is such a
replacement, and r1 forwards with the label of the last one: a route with
r1's own L3VNI goes to the VTEP over the SVI vlan100, one with another VNI
(a downstream VNI route) over vxlan48 with that VNI.

Every test has a prefix of its own.
"""

import ipaddress
import os
import struct
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib import exabgp6_peer, topotest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

R1 = "10.0.0.1"
INJ = "10.0.0.9"
ASN = 65000
VRF = "tenant"
L2VNI = 100
L3VNI = 1000
# downstream VNIs: no VNI of r1
DVNI_A = 2000
DVNI_B = 3000
RD = "10.0.0.9:1000"
RMAC = "02:aa:00:00:00:09"

injector = {}


def build_topo(tgen):
    "r1 and the injector on one link."
    tgen.add_router("r1")
    tgen.add_host("inj", INJ + "/24", "via " + R1)
    tgen.add_link(tgen.gears["r1"], tgen.gears["inj"], "r1-eth0", "inj-eth0")


def setup_module(mod):
    "One VLAN aware bridge and one VXLAN device on r1, start FRR."
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    commands = [
        "ip link add tenant type vrf table 1001",
        "ip link set dev tenant up",
        "ip link add br_default type bridge stp_state 0 vlan_filtering 1",
        "ip link add vxlan48 type vxlan dstport 4789 local %s nolearning "
        "external ttl 64" % R1,
        "ip link set dev vxlan48 master br_default",
        "bridge link set dev vxlan48 vlan_tunnel on",
        "bridge link set dev vxlan48 neigh_suppress on",
        "bridge link set dev vxlan48 learning off",
    ]
    for vid, vni in ((10, L2VNI), (100, L3VNI)):
        commands += [
            "bridge vlan add vid %d dev br_default self" % vid,
            "bridge vlan add dev vxlan48 vid %d" % vid,
            "bridge vlan add dev vxlan48 vid %d tunnel_info id %d" % (vid, vni),
        ]
    commands += ["ip link set dev br_default up", "ip link set dev vxlan48 up"]
    for vid in (10, 100):
        commands += [
            "ip link add link br_default name vlan%d type vlan id %d" % (vid, vid),
            "ip link set dev vlan%d master tenant" % vid,
            "ip link set dev vlan%d up" % vid,
        ]
    for command in commands:
        r1.cmd_raises(command)

    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()

    injector["exabgp"] = exabgp6_peer.Peer(
        tgen.gears["inj"], tgen.logdir, "exabgp6", INJ, [R1]
    )


def teardown_module(_mod):
    if "exabgp" in injector:
        injector["exabgp"].stop()
    get_topogen().stop_topology()


def _r1():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


# what the injector sends


def _attribute(flags, code, value):
    "RFC 4271 4.3: a path attribute with a length of one octet."
    return bytes([flags, code, len(value)]) + value


def _send(nlri, route_targets=(L3VNI,)):
    """One UPDATE that announces nlri, with the route targets 65000:N of
    route_targets, VXLAN encapsulation and the Router's MAC."""
    communities = [wire.rt_ec(ASN, number) for number in route_targets]
    communities += [wire.encap_ec(), wire.router_mac_ec(RMAC)]
    # RFC 4760 3: AFI, SAFI, the next hop with its length, a reserved octet
    reach = struct.pack("!HBB", 25, 70, 4) + wire.ip_bytes(INJ) + b"\x00" + nlri
    attributes = (
        _attribute(0x40, 1, b"\x00")
        + _attribute(0x40, 2, b"")
        + _attribute(0x40, 5, struct.pack("!I", 100))
        + _attribute(0x80, 14, reach)
        + _attribute(0xC0, 16, b"".join(communities))
    )
    body = struct.pack("!HH", 0, len(attributes)) + attributes
    message = b"\xff" * 16 + struct.pack("!HB", 19 + len(body), 2) + body

    path = injector["exabgp"].routes + ".raw"
    with open(path + ".new", "w", encoding="utf-8") as f:
        f.write(message.hex() + "\n")
    os.rename(path + ".new", path)


# what r1 has


def _expect(check, *args):
    "Wait until check(*args) returns None."
    _, result = topotest.run_and_expect(partial(check, *args), None, count=30, wait=1)
    assert result is None, result


def _host(address):
    "A VTEP in an IPv4-mapped IPv6 next hop as the IPv4 address."
    if address and address.startswith("::ffff:") and "." in address:
        return address[len("::ffff:") :]
    return address


def _check_zebra(r1, prefix, vni):
    """None if zebra has prefix in the VRF by the VTEP with vni: over the
    SVI and without a label for the L3VNI, over vxlan48 with the VNI as
    label for a downstream VNI."""
    want = [(INJ, "vlan100", [])]
    if vni != L3VNI:
        want = [(INJ, "vxlan48", [vni])]
    family = "ipv6" if ":" in prefix else "ip"
    output = r1.vtysh_cmd(
        "show %s route vrf %s %s json" % (family, VRF, prefix), isjson=True
    )
    have = [
        [
            (_host(nh.get("ip")), nh.get("interfaceName"), nh.get("labels", []))
            for nh in route.get("nexthops", [])
            if nh.get("active")
        ]
        for route in output.get(prefix, [])
        if route.get("installed")
    ]
    if have == [want]:
        return None
    return "r1: zebra has %s in %s by %s, expected %s" % (prefix, VRF, have, [want])


def _check_unresolved(r1, prefix, gateway):
    "None if bgpd has the one path of prefix by gateway, and it is not valid."
    family = "ipv6" if ":" in prefix else "ipv4"
    output = r1.vtysh_cmd(
        "show bgp vrf %s %s unicast %s json" % (VRF, family, prefix), isjson=True
    )
    have = [
        ([nh.get("ip") for nh in path.get("nexthops", [])], path.get("valid", False))
        for path in output.get("paths", [])
    ]
    if have == [([gateway], False)]:
        return None
    return "r1: paths of %s in %s: %s, expected one by %s, not valid" % (
        prefix,
        VRF,
        have,
        gateway,
    )


def _labels(node):
    "Every VNI text of the paths in the JSON node."
    if isinstance(node, list):
        return [label for item in node for label in _labels(item)]
    if isinstance(node, dict):
        found = [node["vni"]] if isinstance(node.get("vni"), str) else []
        return found + _labels(list(node.values()))
    return []


def _check_bridge_domain(r1, mac, ip, labels):
    "None if the path of the MAC/IP route in bd100 has labels, as (one, two)."
    output = r1.vtysh_cmd(
        "show bgp l2vpn evpn route vni %d mac %s ip %s json" % (L2VNI, mac, ip),
        isjson=True,
    )
    have = _labels(output)
    if have and set(have) == {"%d/%d" % labels}:
        return None
    return "r1: the path of %s %s in VNI %d has the labels %s, expected %s" % (
        mac,
        ip,
        L2VNI,
        have,
        labels,
    )


# the tests


def test_session():
    "The configuration loads, the L3VNI is up and ExaBGP's session too."
    r1 = _r1()
    config_loads_ok(r1)
    injector["exabgp"].start()

    def up():
        reason = injector["exabgp"].running()
        if reason is not None:
            return reason
        return topotest.router_json_cmp(
            r1,
            "show bgp l2vpn evpn summary json",
            {"peers": {INJ: {"state": "Established"}}},
        ) or topotest.router_json_cmp(
            r1, "show evpn vni %d json" % L3VNI, {"state": "Up"}
        )

    _expect(up)


@pytest.mark.parametrize("prefix", ["198.51.100.0/26", "2001:db8:51:1::/64"])
def test_prefix_route_label_changes(prefix):
    """The label is all that changes: from the L3VNI to a downstream VNI, to
    another one and back."""
    r1 = _r1()
    for vni in (L3VNI, DVNI_A, DVNI_B, L3VNI):
        _send(wire.type5_nlri(RD, prefix, vni))
        _expect(_check_zebra, r1, prefix, vni)


@pytest.mark.parametrize("vni", [L3VNI, DVNI_B])
@pytest.mark.parametrize(
    "network, gateway",
    [("198.51.100.%d/28", "192.0.2.50"), ("2001:db8:51:%d::/64", "2001:db8:2::50")],
)
def test_prefix_route_loses_gateway_and_changes_label(network, gateway, vni):
    """A route with a gateway IP as overlay index, which r1 does not resolve,
    is not valid. One UPDATE takes the gateway away and changes the label:
    the route forwards to the VTEP with the new label."""
    r1 = _r1()
    prefix = network % (64 if vni == L3VNI else 80)
    _send(wire.type5_nlri(RD, prefix, DVNI_A, gateway=gateway))
    _expect(_check_unresolved, r1, prefix, gateway)
    _send(wire.type5_nlri(RD, prefix, vni))
    _expect(_check_zebra, r1, prefix, vni)


def test_prefix_route_label_changes_with_route_target():
    """A changed set of route targets takes the route out of the VRFs of the
    old set and imports it by the new one, within one UPDATE: the VRF gets
    its removed path back before anything reaps it, with the new label."""
    r1 = _r1()
    prefix = "198.51.100.96/28"
    _send(wire.type5_nlri(RD, prefix, DVNI_A))
    _expect(_check_zebra, r1, prefix, DVNI_A)
    _send(wire.type5_nlri(RD, prefix, DVNI_B), route_targets=(L3VNI, 9))
    _expect(_check_zebra, r1, prefix, DVNI_B)


@pytest.mark.parametrize("ip", ["203.0.113.77", "2001:db8:113::77"])
def test_macip_route_second_label_changes(ip):
    """The second label of a MAC/IP route is the one of the host route in the
    VRF. The path of the bridge domain shows the labels of the route."""
    r1 = _r1()
    mac = "02:aa:00:00:01:%02d" % ipaddress.ip_address(ip).version
    prefix = str(ipaddress.ip_network(ip))
    for vni in (L3VNI, DVNI_A, L3VNI):
        _send(
            wire.type2_nlri(RD, mac, ip, label1=L2VNI, label2=vni),
            route_targets=(L2VNI, L3VNI),
        )
        _expect(_check_zebra, r1, prefix, vni)
        _expect(_check_bridge_domain, r1, mac, ip, (L2VNI, vni))


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
