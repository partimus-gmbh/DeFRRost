# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A customer of r1 for the suites of this directory: SRC is a VRF of r1 whose
neighbor is a VRF of r2 of its own, CE, on the second link. SRC exports its
routes to the VPN. DST is a VRF of r1 without a neighbor.
"""

from gr_complete_lib import Log, expect, neighbor
from lib.mgmt_edit import VRF_LIST, edit_ok

ADDR = {"r1": "192.168.2.1", "r2": "192.168.2.2"}
VRF_OF = {"r1": "SRC", "r2": "CE"}
SRC_NET = "10.60.1.0/24"
DST_NET = "10.70.1.0/24"
TARGET = {"SRC": 1, "DST": 2}
DST_BGP = "/frr-vrf:vrf[name='DST']/frr-bgp:bgp"
SRC_BGP = "/frr-vrf:vrf[name='SRC']/frr-bgp:bgp"


def customer_devices(tgen):
    "The VRFs SRC and DST of r1 and CE of r2 in the kernel."
    for name, vrf in VRF_OF.items():
        router = tgen.gears[name]
        router.cmd_raises("ip link add %s type vrf table 20" % vrf)
        router.cmd_raises("ip link set %s up" % vrf)
        router.cmd_raises("ip link set %s-eth1 master %s" % (name, vrf))
        router.cmd_raises("ip addr add %s/24 dev %s-eth1" % (ADDR[name], name))
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add DST type vrf table 30")
    r1.cmd_raises("ip link set DST up")


def target(vrf):
    "The route target of vrf, as a list for the model."
    return {"as2": [{"global-admin": 65000, "local-admin": TARGET[vrf]}]}


def leaking(vrf):
    "vrf exports its routes to the VPN with its target."
    return {
        "export-label": 100 + TARGET[vrf],
        "export-route-distinguisher": {
            "as2": {"administrator": 65000, "assigned-number": TARGET[vrf]}
        },
        "export-route-target": target(vrf),
        "export-to-vpn": True,
    }


def imports(r1, bgp, vrf):
    "r1's instance at the path bgp imports the routes of vrf by their target."
    leaves = {"import-route-target": target(vrf), "import-from-vpn": True}
    family = {"ipv4-unicast": {"vpn-leaking": leaves}}
    edit_ok(r1, "merge", bgp, {"frr-bgp:bgp": {"address-family": family}})


def instance(router_id, net, peer=None):
    "An instance that originates net, with the neighbor peer."
    bgp = {
        "autonomous-system": 65000,
        "router-id": router_id,
        "network-requires-rib-route": False,
        "address-family": {"ipv4-unicast": {"network": [{"prefix": net}]}},
    }
    if peer:
        bgp["neighbor-defaults"] = {
            "timers": {"connect-retry": 1},
            "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
        }
        bgp["neighbor"] = [{"address": peer, "remote-as": 65000}]
    return bgp


def customer_configure(r1, r2):
    "The instances of CE, SRC and DST."
    log = Log(r2, "bgpd")
    ce = instance(ADDR["r2"], SRC_NET, ADDR["r1"])
    ce["graceful-restart"] = {"restart-time": 2}
    # shut down first: enabling it starts the window with the short restart time
    ce["admin-state"] = "disable"
    entry = {"name": "CE", "type": "underlay", "frr-bgp:bgp": ce}
    edit_ok(r2, "merge", "/frr-vrf:vrf[name='CE']", {VRF_LIST: [entry]})
    edit_ok(r2, "remove", "/frr-vrf:vrf[name='CE']/frr-bgp:bgp/admin-state")
    expect(log.has("VRF CE: Startup timer expired"), "r2's startup window in CE")
    src = instance(ADDR["r1"], "10.60.2.0/24", ADDR["r2"])
    src["address-family"]["ipv4-unicast"]["vpn-leaking"] = leaking("SRC")
    dst = instance("10.0.0.1", DST_NET)
    dst["address-family"]["ipv4-unicast"]["vpn-leaking"] = leaking("DST")
    for name, bgp in (("SRC", src), ("DST", dst)):
        entry = {"name": name, "type": "tenant", "frr-bgp:bgp": bgp}
        edit_ok(r1, "merge", "/frr-vrf:vrf[name='%s']" % name, {VRF_LIST: [entry]})


def customer_up(r1):
    "A check: SRC's session to CE is Established."

    def check():
        state = neighbor(r1, ADDR["r2"], "SRC").get("bgpState")
        return None if state == "Established" else "SRC: %s" % state

    return check


def customer(r2, there):
    "CE has its session to r1, or shuts it."
    peer = {"address": ADDR["r1"], "admin-state": "enable" if there else "disable"}
    ce = "/frr-vrf:vrf[name='CE']/frr-bgp:bgp"
    edit_ok(r2, "merge", ce, {"frr-bgp:bgp": {"neighbor": [peer]}})
