#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The AS of the tenant in the AS path of a peer's IP prefix route that goes to
the VPN table: the allow-own-as of the peer, in the family it sent the route
in, decides at the receipt and at the import into a tenant with the AS of the
session. A tenant with another AS takes no such route.

The peer is an iBGP neighbor of leaf2 (AS 65000) in the EVPN family alone. Its
prefix routes name no encapsulation, so they are routes of the VPN table, and
the tenants t10 (AS 65000) and t20 (AS 65020) import them from there. The routes
are whole UPDATEs, for the AS path in them. Routes and checks:
irb_import_common.py.
"""

import ipaddress
import os
import struct
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import get_topogen

from lib.mgmt_edit import vrf_xpath
from irb_edge_common import edits_ok, expect, typed_merge
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_l3vni as setup_module,
    teardown_module,
    INJ_IP,
    check_injected,
    inject,
)
from irb_receive_malformed_common import send_raw, session
from irb_import_common import L3VNI, leaf2, new_prefixes, offer, prefix_route


def update(route, as_path):
    "The UPDATE of route with the AS path as_path, one sequence, as hex."

    def attribute(flags, kind, value):
        return bytes([flags, kind, len(value)]) + value

    path = bytes([2, len(as_path)]) + b"".join(struct.pack("!I", a) for a in as_path)
    nlri = bytes.fromhex(route["nlri"])
    nexthop = ipaddress.ip_address(INJ_IP).packed
    attributes = attribute(0x40, 1, b"\x00")
    attributes += attribute(0x40, 2, path)
    attributes += attribute(0x40, 5, struct.pack("!I", 100))
    attributes += attribute(0xC0, 16, bytes.fromhex(route["ecom"]))
    # L2VPN EVPN
    attributes += attribute(
        0x80, 14, b"\x00\x19\x46" + bytes([len(nexthop)]) + nexthop + b"\x00" + nlri
    )
    body = struct.pack("!HH", 0, len(attributes)) + attributes
    return (b"\xff" * 16 + struct.pack("!HB", 19 + len(body), 2) + body).hex()


def withdrawal(prefixes):
    "The UPDATE that withdraws the routes of prefixes, as hex."
    nlri = b"".join(bytes.fromhex(prefix_route(p, encaps=())["nlri"]) for p in prefixes)
    value = b"\x00\x19\x46" + nlri
    attribute = bytes([0x90, 15]) + struct.pack("!H", len(value)) + value
    body = struct.pack("!HH", 0, len(attribute)) + attribute
    return (b"\xff" * 16 + struct.pack("!HB", 19 + len(body), 2) + body).hex()


def tenant_from_vpn(vrf="T10", number=65000):
    """The tenant with the AS number imports the routes of the route target of
    t10's L3VNI from the VPN table."""
    target = {"as2": [{"global-admin": 65000, "local-admin": L3VNI}]}
    leaking = {"import-from-vpn": True, "import-route-target": target}
    families = {"ipv4-unicast": {"vpn-leaking": leaking}}
    families["ipv6-unicast"] = {"vpn-leaking": leaking}
    bgp = {"autonomous-system": number, "address-family": families}
    edits_ok(leaf2(), [typed_merge(leaf2(), vrf, {"frr-bgp:bgp": bgp})])


def check_path(prefix, evpn, vrf="t10", present=True):
    "bgpd has a path to prefix, or has none: received in EVPN, or in vrf."
    if evpn:
        out = leaf2().vtysh_cmd(
            "show bgp l2vpn evpn route type prefix json", isjson=True
        )
        net = ipaddress.ip_network(prefix)
        key = "[%s]" % net.network_address
        have = [
            p for rd in out.values() if isinstance(rd, dict) for p in rd if key in p
        ]
    else:
        have = (
            leaf2()
            .vtysh_cmd(
                "show bgp vrf %s %s unicast %s json"
                % (vrf, "ipv6" if ":" in prefix else "ipv4", prefix),
                isjson=True,
            )
            .get("paths", [])
        )
    if bool(have) == present:
        return None
    return "%s has %s of %s" % ("EVPN" if evpn else vrf, have or "no path", prefix)


def own_as_set(evpn, others=None):
    """allow-own-as of the peer in EVPN, and in the VPN families. None: unset.
    Returns with the session up: a change can reset it."""
    neighbor = "/frr-bgp:bgp/neighbor[address='%s']/address-family/" % INJ_IP
    # a change replays what the peer has sent, which the injector does not do
    keep = vrf_xpath("default", neighbor + "l2vpn-evpn/keep-pre-policy-routes")
    edits = [("merge", keep, {"frr-bgp:keep-pre-policy-routes": True})]
    for family, value in (
        ("l2vpn-evpn", evpn),
        ("ipv4-vpn", others),
        ("ipv6-vpn", others),
    ):
        path = vrf_xpath("default", neighbor + family + "/allow-own-as")
        if value is None:
            edits.append(("remove", path, None))
        else:
            edits.append(("merge", path, {"frr-bgp:allow-own-as": value}))
    edits_ok(leaf2(), edits)

    def up():
        state = session(leaf2())["bgpState"]
        return None if state == "Established" else state

    expect(up)


def test_own_as_of_the_evpn_family_at_the_vpn_import():
    """The peer may send the AS of leaf2 once. A route without it and a route
    with it are received, and the tenant imports both."""
    offer([], marker=False)
    own_as_set(1)
    tenant_from_vpn()
    other, own = new_prefixes(), new_prefixes()
    messages = [update(prefix_route(p, encaps=()), [65001]) for p in other]
    messages += [update(prefix_route(p, encaps=()), [65001, 65000]) for p in own]
    send_raw(get_topogen(), messages)
    for prefix in other + own:
        expect(check_path, prefix, True)
    for prefix in other:
        expect(check_path, prefix, False)
    for prefix in own:
        expect(check_path, prefix, False, count=10)
    send_raw(get_topogen(), [withdrawal(other + own)])
    expect(check_injected, leaf2(), 0)
    for prefix in other + own:
        expect(check_path, prefix, True, present=False)
        expect(check_path, prefix, False, present=False)


def test_own_as_of_another_as_at_the_vpn_import():
    """The AS of t20 is none that receipt asks for. No number lets its route into
    t20: not one in the VPN families of the peer, and not one in EVPN."""
    leaf2().cmd_raises("ip link add t20 type vrf table 20")
    leaf2().cmd_raises("ip link set t20 up")
    # ExaBGP does not know the raw routes: its restart alone takes them away
    inject(get_topogen(), [])
    tenant_from_vpn("t20", 65020)
    own_as_set(None, others=2)
    other, own = new_prefixes(), new_prefixes()
    messages = [update(prefix_route(p, encaps=()), [65001]) for p in other]
    messages += [update(prefix_route(p, encaps=()), [65001, 65020]) for p in own]
    send_raw(get_topogen(), messages)
    for prefix in other + own:
        expect(check_path, prefix, True)
    for prefix in other:
        expect(check_path, prefix, False, "t20")
    for prefix in own:
        expect(check_path, prefix, False, "t20", present=False)
    for value in (1, "unlimited", None):
        own_as_set(value)
        for prefix in own:
            expect(check_path, prefix, True)
            expect(check_path, prefix, False, "t20", present=False)
        for prefix in other:
            expect(check_path, prefix, False, "t20")
