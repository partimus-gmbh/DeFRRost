#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd restarts, and a table that imports routes is complete behind all of them,
whatever table they come from and whichever of its sources ends its wait first.

r1 imports in each way there is. Its own neighbors are the fabric, that is r2 and
x in vrf default, and the customer CE in the VRF SRC (gr_customer_lib.py).

- RED: an EVPN type 5 route of r2 by its L3VNI, and CE's route by route target.
- DST: CE's route by route target, a VPN route of r2, and of each family an EVPN
  type 5 route of x that has a label and no encapsulation and comes through the
  VPN table.
- vrf default, the global table: CE's route by route target.

x is ExaBGP on the link of r1 and r2. It has no graceful restart, so r1 does not
wait for its End-of-RIB: r2 comes when x's routes are there.

zebra removes what a table did not get again when it hears that the table is
complete. The order is read from zebra's log, with the fabric back before the
customer and the other way round, and with zebra's answers about the next hops
of all of them behind the waits: bgpd talks to zebra through zapi_relay.py.
"""

import os
import sys

import pytest
from lib import exabgp6_peer, topotest
from lib.mgmt_edit import VRF_LIST, edit_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    DEFAULT_BGP,
    LO,
    RED_BGP,
    RED_KEPT,
    R2,
    RELAY,
    Heard,
    Log,
    Relay,
    Size,
    build_topo,
    expect,
    r1_mode,
    session_up,
    session_without_r_bit,
    show,
    start,
    start_bgpd,
    topology,
)
from gr_customer_lib import (
    ADDR,
    DST_BGP,
    SRC_BGP,
    SRC_NET,
    customer,
    customer_configure,
    customer_devices,
    customer_up,
    imports,
    instance,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SIZE = Size(macs=3, nets=0)
CE = ADDR["r2"]
X = "192.168.1.9"
# the next hops of r2's VPN route and of x's routes: the neighbor behind each, and
# the label r1 reaches it with, which a VPN route asks for
VPN_LO = "10.0.0.3"
X_LO = "10.0.0.9"
LABELED = {VPN_LO: (R2, 300), X_LO: (X, 900)}
X_NETS = {"ipv4": "10.80.1.0/24", "ipv6": "2001:db8:80::/48"}
VPN_NET = "10.90.1.0/24"
# the route targets of x's routes, 65000:77, and of r2's VPN route
X_ECOM = "0002fde80000004d"
X_TARGET = 77
VPN_TARGET = 3
DEFER = 60
# what zebra has to hear of each table that imports before its end
IMPORTED = {
    ("RED", "ipv4"): [RED_KEPT, SRC_NET],
    ("DST", "ipv4"): [SRC_NET, VPN_NET, X_NETS["ipv4"]],
    ("DST", "ipv6"): [X_NETS["ipv6"]],
    ("default", "ipv4"): [SRC_NET],
}
# the wait that ends when a side is back, and the tables it feeds
WAIT = {"fabric": ("default", "l2vpn"), "customer": ("SRC", "ipv4")}
FED = {
    "fabric": list(IMPORTED),
    "customer": [table for table, nets in IMPORTED.items() if SRC_NET in nets],
}
TABLES = pytest.mark.parametrize("table", list(IMPORTED), ids="-".join)
# zebra's log of the restarts: {the side that came first, or "answers": Heard}
SEEN = {}


def topo(tgen):
    "The routers, and x on the link of vrf default."
    build_topo(tgen)
    tgen.add_host("x", X + "/24", "via 192.168.1.1")
    tgen.gears["s1"].add_link(tgen.gears["x"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed")
    tgen = topology(request.module.__name__, SIZE, topo)
    customer_devices(tgen)
    r2 = tgen.gears["r2"]
    r2.cmd_raises("ip link add SITE type vrf table 40")
    r2.cmd_raises("ip link set SITE up")
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module")
def x(tgen):
    "x, which is not started."
    x = exabgp6_peer.Peer(tgen.gears["x"], tgen.logdir, "x", X, ["192.168.1.1"])
    yield x
    x.stop()


@pytest.fixture(scope="module")
def relay(tgen):
    "The relay at r1, with bgpd's connection to zebra through it from now on."
    r1 = tgen.gears["r1"]
    relay = Relay(r1)
    options = r1.net.daemons_options
    options["bgpd"] = "%s -z %s" % (options.get("bgpd", ""), RELAY)
    yield relay
    relay.close()


def targets(*numbers):
    "A list of route targets for the model."
    return {"as2": [{"global-admin": 65000, "local-admin": n} for n in numbers]}


def dst_imports_the_fabric(r1):
    "DST takes the route targets of r2's VPN route and of x's routes too."
    wanted = {"ipv4": targets(VPN_TARGET, X_TARGET), "ipv6": targets(X_TARGET)}
    families = {
        "%s-unicast"
        % family: {
            "vpn-leaking": {"import-route-target": listed, "import-from-vpn": True}
        }
        for family, listed in wanted.items()
    }
    edit_ok(r1, "merge", DST_BGP, {"frr-bgp:bgp": {"address-family": families}})


def configure(r1, r2):
    "x's session, the VPN session, r2's VPN route and the imports of r1."
    customer_configure(r1, r2)
    # the global table takes routes from the VPN table like a tenant
    entry = {"name": "default", "type": "shared"}
    edit_ok(r1, "merge", "/frr-vrf:vrf[name='default']", {VRF_LIST: [entry]})
    for bgp in (RED_BGP, DST_BGP, DEFAULT_BGP):
        imports(r1, bgp, "SRC")
    dst_imports_the_fabric(r1)
    peer = {
        "address": X,
        "remote-as": 65000,
        "transport": {"passive-mode": True},
        "timers": {"keepalive": 60, "holdtime": 180},
        "address-family": {"ipv4-unicast": {"admin-state": "disable"}},
    }
    edit_ok(r1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": {"neighbor": [peer]}})
    vpn = {"address-family": {"ipv4-vpn": {"admin-state": "enable"}}}
    routes = [
        {
            "prefix": address + "/32",
            "gateway": [{"address": via, "label": [label]}],
        }
        for address, (via, label) in LABELED.items()
    ]
    static = "/frr-vrf:vrf[name='default']/frr-static:static-routes"
    edit_ok(r1, "merge", static, {"frr-static:static-routes": {"route": routes}})
    for router in (r1, r2):
        edit_ok(
            router, "merge", DEFAULT_BGP, {"frr-bgp:bgp": {"neighbor-defaults": vpn}}
        )
    site = instance(LO["r2"], VPN_NET)
    site["address-family"]["ipv4-unicast"]["vpn-leaking"] = {
        "export-label": 200,
        "export-next-hop": VPN_LO,
        "export-route-distinguisher": {
            "as2": {"administrator": 65000, "assigned-number": VPN_TARGET}
        },
        "export-route-target": targets(VPN_TARGET),
        "export-to-vpn": True,
    }
    entry = {"name": "SITE", "type": "tenant", "frr-bgp:bgp": site}
    edit_ok(r2, "merge", "/frr-vrf:vrf[name='SITE']", {VRF_LIST: [entry]})


def x_routes(r1):
    "A check: r1 has x's routes."

    def check():
        out = show(r1, "show bgp l2vpn evpn summary json", daemon="bgpd")
        got = out.get("peers", {}).get(X, {})
        return None if got.get("pfxRcd") == len(X_NETS) else "x: %s" % got

    return check


def all_selected(r1):
    "r1 has selected every import."

    def check():
        for (vrf, family), nets in IMPORTED.items():
            cmd = "show bgp vrf %s %s unicast json" % (vrf, family)
            routes = show(r1, cmd, daemon="bgpd").get("routes", {})
            missing = [
                net
                for net in nets
                if not any(path.get("bestpath") for path in routes.get(net, []))
            ]
            if missing:
                return "%s %s: not selected: %s" % (vrf, family, missing)
        return None

    expect(check, "the imports of r1")


def link(r2, there):
    "r2's link to r1 is up, or not."
    r2.cmd_raises("ip link set r2-eth0 %s" % ("up" if there else "down"))


def x_starts(tgen, x):
    "x sends r1 its routes."
    route = {"type": 5, "rd": X + ":1", "vni": 100, "ecom": X_ECOM, "nexthop": X_LO}
    x.start([dict(route, prefix=net) for net in X_NETS.values()])
    expect(x_routes(tgen.gears["r1"]), "x's routes", count=90)


def both_away(tgen, x):
    "r1's bgpd is stopped, and neither side can come back."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.killRouterDaemons(["bgpd"])
    expect(session_up(tgen, False), "the session stays with bgpd stopped")
    x.stop()
    customer(r2, False)
    link(r2, False)


def comes(tgen, x, side):
    "The side is back."
    if side == "customer":
        customer(tgen.gears["r2"], True)
        return
    x_starts(tgen, x)
    link(tgen.gears["r2"], True)


def all_ended(r1, heard):
    "r1 has all imports, and zebra heard the end of each table that has them."
    all_selected(r1)
    for vrf, family in IMPORTED:
        expect(heard.ended(vrf, family), "the wait of %s" % vrf, count=30)


def test_start(tgen, relay, x):
    "r1 is a restarter in every instance and has all imports."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    start(tgen, SIZE)
    configure(r1, r2)
    gr = {"graceful-restart": {"select-defer-time": DEFER}}
    for bgp in (DEFAULT_BGP, SRC_BGP):
        edit_ok(r1, "merge", bgp, {"frr-bgp:bgp": gr})
    r1_mode(r1, "instances")
    expect(session_without_r_bit(r1), "the session as a restarter", count=60)
    expect(customer_up(r1), "SRC's session")
    x_starts(tgen, x)
    all_selected(r1)


@pytest.mark.parametrize("first, second", [list(WAIT), list(WAIT)[::-1]])
def test_restart(tgen, relay, x, first, second):
    """r1's bgpd restarts. The side first comes back, and the wait for it ends. No
    table that imports from the other one is complete then, and each is with it."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    both_away(tgen, x)
    heard = Heard(r1)
    try:
        start_bgpd(r1)
        comes(tgen, x, first)
        expect(heard.ended(*WAIT[first]), "the wait for the %s" % first, count=40)
        topotest.sleep(5, "r1 tells zebra what it can")
        assert heard.ended(*WAIT[second])() is not None, "%s: no wait" % second
        early = [table for table in FED[second] if heard.ended(*table)() is None]
        comes(tgen, x, second)
        expect(heard.ended(*WAIT[second]), "the wait for the %s" % second, count=40)
        all_ended(r1, heard)
    finally:
        link(r2, True)
    SEEN[first] = heard
    assert not early, "complete without the %s: %s" % (second, early)


def test_next_hops_answered_after_the_waits(tgen, relay, x):
    """The routes of both sides and the End-of-RIBs are there before bgpd's
    questions about their next hops reach zebra."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    both_away(tgen, x)
    log, heard = Log(r1, "bgpd"), Heard(r1)
    try:
        start_bgpd(r1)
        relay.do("stall")
        for side in WAIT:
            comes(tgen, x, side)
        for end in ("L2VPN EVPN from %s" % R2, "IPv4 Unicast from %s" % CE):
            expect(log.has("rcvd End-of-RIB for " + end), "r1's log", count=90)
        answer = "Rcvd NH update %s/32"
        for address in (LO["r2"], VPN_LO, X_LO):
            assert log.has(answer % address)() is not None, "zebra answered before"
        topotest.sleep(5, "the waits end")
    finally:
        relay.do("pass")
        link(r2, True)
    all_ended(r1, heard)
    SEEN["answers"] = heard


@TABLES
@pytest.mark.parametrize("restart", ["fabric", "customer", "answers"])
def test_the_end_is_behind_the_imports(restart, table):
    "zebra heard that the table is complete once, behind each route it imports."
    assert restart in SEEN, "the restart did not come to its end"
    vrf = table[0]
    routes = [("route", vrf, net) for net in IMPORTED[table]]
    SEEN[restart].end_is_behind(*table, routes)


def test_vrf_device_behind_the_routes(tgen, relay, x):
    """DST has no device when bgpd starts, and gets it when the waits are over and
    every route is there. DST has all imports then."""
    r1 = tgen.gears["r1"]
    both_away(tgen, x)
    r1.cmd_raises("ip link del DST")
    heard = Heard(r1)
    try:
        start_bgpd(r1)
        for side in WAIT:
            comes(tgen, x, side)
            expect(heard.ended(*WAIT[side]), "the wait for the %s" % side, count=40)
    finally:
        link(tgen.gears["r2"], True)
        r1.cmd_raises("ip link add DST type vrf table 30")
        r1.cmd_raises("ip link set DST up")
    all_selected(r1)
    due = {
        ("route", vrf, net)
        for (vrf, _), nets in IMPORTED.items()
        for net in nets
        if vrf == "DST"
    }

    def told():
        missing = due - set(heard.events())
        return "zebra has not heard of %s" % missing if missing else None

    expect(told, "DST's routes at zebra")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
