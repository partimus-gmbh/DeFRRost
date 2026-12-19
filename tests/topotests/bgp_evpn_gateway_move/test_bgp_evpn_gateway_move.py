#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An EVPN IP prefix route (type 5) whose gateway IP overlay index (RFC 9136
section 3.2) is a host that moves between VTEPs, is withdrawn and comes
back, while the prefix route itself never changes.

          h1                                    ga        gb
          |                                     |         |
       +--+--+            s1                 +--+--+   +--+--+
       | pe1 +------------+------------------+ pe2 |   | pe3 |
       +-----+            +------------------+-----+   +--+--+
                          +---------------------------------+

pe1, pe2 and pe3 are VTEPs of one domain, iBGP in AS 65000, with the
tenant vrf-blue (L3VNI 2234) and its bridge domain bd100 (VNI 100,
10.20.0.0/24, SVI br100 with 10.20.0.N on peN). pe2 advertises its static
route 100.0.0.21/32 through 10.20.0.5 on br100 as a type-5 route with the
gateway IP G = 10.20.0.5. ga and gb are one host G in two places: the same
MAC and addresses (10.20.0.5/24, 100.0.0.21/32), ga behind pe2 and gb
behind pe3, and only one of the two links is up at a time. h1 (10.20.0.10)
is a host of bd100 behind pe1.

pe1 resolves the gateway IP over G's MAC/IP route and installs the prefix
through the VTEP that advertises G. At each step, on pe1: the type-5 route
as it was, the tenant route and its next hop (the VTEP of G's current
place), the neighbor entry of G, the FDB entry of G's MAC, and a packet
from h1 to 100.0.0.21 that G answers at its current place.

1. G is behind pe2.
2. G moves: ga's link goes down, gb's comes up and gb speaks.
3. G is withdrawn: gb's link goes down and pe3 forgets G.
4. G comes back behind pe3.

After the last step pe1's state must equal its state rebuilt by a restart
and by a replay of zebra to bgpd (lib/evpn_oracle.py), and zebra's
installed entries must be the kernel's.

Knobs: the domain's resolve-gateway-ip is enable on every VTEP, the tests
at the end take pe1 through its three states: unset and disable (the
type-5 route is not installed through G) and enable. pe2's vrf-blue has
ip-prefix-routes ipv4 advertise and gateway-ip enable and redistributes its
static routes.
"""

import json
import os
import platform
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import evpn_oracle, evpn_state, topotest
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

PES = ["pe1", "pe2", "pe3"]
VRF = "vrf-blue"
L3VNI = 2234
L2_SVI = "br100"
L3_SVI = "br{}".format(L3VNI)
VXLAN = "vxlan100"
MODULE = "frr-services:services"
SERVICES = "/" + MODULE
# G: the gateway IP of the type-5 route, one host in two places
G_MAC = "1a:2b:3c:4d:5e:05"
G_IP = "10.20.0.5"
PREFIX = "100.0.0.21/32"
TARGET = "100.0.0.21"
H1_IP = "10.20.0.10"
VTEP = {"pe1": "10.100.0.1", "pe2": "10.100.0.2", "pe3": "10.100.0.3"}
# the PE each place of G hangs off, and the port there
PLACE = {"ga": ("pe2", "pe2-eth1"), "gb": ("pe3", "pe3-eth1")}
# the type-5 route's identity in pe1's EVPN table: pe2's RD of vrf-blue,
# router ID and L3VNI
TYPE5_RD = "10.100.0.2:2234"
TYPE5 = "[5]:[0]:[32]:[100.0.0.21]"

# pe1's type-5 route as the first step saw it
_first_type5 = {}


def build_topo(tgen):
    "Build function"

    for rname in PES:
        tgen.add_router(rname)

    switch = tgen.add_switch("s1")
    for rname in PES:
        switch.add_link(tgen.gears[rname])

    tgen.add_host("h1", "{}/24".format(H1_IP), "via 10.20.0.1")
    tgen.add_host("ga", "{}/24".format(G_IP), "via 10.20.0.2")
    tgen.add_host("gb", "{}/24".format(G_IP), "via 10.20.0.3")
    tgen.add_link(tgen.gears["pe1"], tgen.gears["h1"], "pe1-eth1", "h1-eth0")
    tgen.add_link(tgen.gears["pe2"], tgen.gears["ga"], "pe2-eth1", "ga-eth0")
    tgen.add_link(tgen.gears["pe3"], tgen.gears["gb"], "pe3-eth1", "gb-eth0")


def setup_module(mod):
    "Sets up the pytest environment"

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    krel = platform.release()
    if topotest.version_cmp(krel, "4.18") < 0:
        logger.info("EVPN tests need kernel 4.18, have {}".format(krel))
        return pytest.skip("Skipping EVPN gateway move test. Kernel not supported")

    for idx, rname in enumerate(PES, start=1):
        tgen.net[rname].cmd_raises(
            """
ip link add {vrf} type vrf table 10
ip link set dev {vrf} up
ip link add br100 address 52:54:00:00:0{n}:64 type bridge stp_state 0
ip link set dev br100 master {vrf}
ip addr add 10.20.0.{n}/24 dev br100
ip link add vxlan100 type vxlan id 100 dstport 4789 local 10.100.0.{n} nolearning
ip link set dev vxlan100 master br100
ip link set dev br100 up
ip link set dev vxlan100 up
ip link add br{l3vni} address 52:54:00:00:0{n}:ba type bridge stp_state 0
ip link set dev br{l3vni} master {vrf}
ip link add vxlan{l3vni} type vxlan id {l3vni} dstport 4789 local 10.100.0.{n} nolearning
ip link set dev vxlan{l3vni} master br{l3vni}
ip link set dev br{l3vni} up
ip link set dev vxlan{l3vni} up
ip link set dev {rname}-eth1 master br100
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv4.neigh.br100.base_reachable_time_ms=3600000
ip link set dev br100 type bridge ageing_time 360000
""".format(
                vrf=VRF, n=idx, l3vni=L3VNI, rname=rname
            )
        )
    # gb's place is empty at the start
    tgen.net["pe1"].cmd_raises("ip link set dev pe1-eth1 up")
    tgen.net["pe2"].cmd_raises("ip link set dev pe2-eth1 up")
    tgen.net["pe3"].cmd_raises("ip link set dev pe3-eth1 down")

    for host in PLACE:
        tgen.net[host].cmd_raises(
            """
ip link set dev {host}-eth0 address {mac}
ip addr add {target}/32 dev lo
sysctl -w net.ipv4.neigh.{host}-eth0.base_reachable_time_ms=3600000
""".format(
                host=host, mac=G_MAC, target=TARGET
            )
        )

    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def _json(router, cmd):
    "The JSON a vtysh show prints, parsed strictly."
    return json.loads(router.vtysh_cmd(cmd))


def _sh_json(node, cmd):
    "The JSON a shell command prints on node: a failure fails the test."
    return json.loads(node.cmd_raises(cmd))


def _type5(router):
    """The paths of the type-5 route of 100.0.0.21/32 in router's EVPN table,
    without the fields that change while a path stays the same (its time,
    the table's version: IGNORED of lib/evpn_state.py), None if there is
    none."""
    output = _json(
        router, "show bgp l2vpn evpn route rd {} type prefix json".format(TYPE5_RD)
    )
    route = output.get(TYPE5_RD, {}).get(TYPE5)
    if route is None:
        return None
    paths = [path for paths in route["paths"] for path in paths]
    return sorted(
        (evpn_state.stripped(path) for path in paths),
        key=lambda path: json.dumps(path, sort_keys=True),
    )


def _check_type5_unchanged(pe1):
    "pe1's type-5 route is the one the first step saw."
    paths = _type5(pe1)
    if paths != _first_type5["paths"]:
        return "type-5 route changed: {} -> {}".format(_first_type5["paths"], paths)
    return None


def _check_tenant_route(pe1, vtep):
    """pe1's BGP path of the prefix is valid and best with the next hop G,
    zebra installed it through G resolved over the L3VNI SVI to vtep, and
    the kernel holds it through vtep."""
    output = _json(pe1, "show bgp vrf {} ipv4 unicast {} json".format(VRF, PREFIX))
    paths = output.get("paths", [])
    if not any(
        path.get("valid")
        and path.get("bestpath", {}).get("overall")
        and [nh.get("ip") for nh in path.get("nexthops", [])] == [G_IP]
        for path in paths
    ):
        return "no valid best path through {}: {}".format(G_IP, paths)

    output = _json(pe1, "show ip route vrf {} {} json".format(VRF, PREFIX))
    entries = output.get(PREFIX, [])
    installed = [
        e for e in entries if e.get("protocol") == "bgp" and e.get("installed")
    ]
    if len(installed) != 1:
        return "zebra has not one installed route: {}".format(entries)
    nexthops = installed[0].get("nexthops", [])
    recursive = [nh for nh in nexthops if nh.get("recursive")]
    resolvers = [nh for nh in nexthops if nh.get("resolver")]
    if [nh.get("ip") for nh in recursive] != [G_IP] or [
        (nh.get("ip"), nh.get("interfaceName"), nh.get("fib")) for nh in resolvers
    ] != [(vtep, L3_SVI, True)]:
        return "zebra's route is not through {} over {} on {}: {}".format(
            G_IP, vtep, L3_SVI, nexthops
        )

    rows = _sh_json(pe1, "ip -j route show vrf {} {}".format(VRF, PREFIX))
    if [(r.get("gateway"), r.get("dev")) for r in rows] != [(vtep, L3_SVI)]:
        return "the kernel's route is not through {} on {}: {}".format(
            vtep, L3_SVI, rows
        )
    return None


def _check_no_tenant_route(pe1):
    "pe1 installs no route of the prefix, in zebra or in the kernel."
    output = _json(pe1, "show ip route vrf {} {} json".format(VRF, PREFIX))
    if output.get(PREFIX):
        return "zebra still has {}: {}".format(PREFIX, output)
    rows = _sh_json(pe1, "ip -j route show vrf {} {}".format(VRF, PREFIX))
    if rows:
        return "the kernel still has {}: {}".format(PREFIX, rows)
    return None


def _check_g_entries(pe1, vtep):
    """pe1's entries of G: zebra's MAC and neighbor are remote at vtep (None:
    there are none), the kernel's neighbor of G on the SVI has G's MAC, and
    the kernel's FDB sends G's MAC to vtep."""
    macs = _json(pe1, "show evpn mac vni all json").get("100", {})
    mac = macs.get("macs", {}).get(G_MAC)
    neigh = _json(pe1, "show evpn arp-cache vni all json").get("100", {}).get(G_IP)
    rows = _sh_json(pe1, "ip -j neigh show {} dev {}".format(G_IP, L2_SVI))
    fdb = [
        r
        for r in _sh_json(pe1, "bridge -j fdb show dev {}".format(VXLAN))
        if r.get("mac") == G_MAC and "dst" in r
    ]
    if vtep is None:
        if mac or neigh or rows or fdb:
            return "G is still known: mac {} neighbor {} kernel {} fdb {}".format(
                mac, neigh, rows, fdb
            )
        return None
    if (mac or {}).get("type") != "remote" or mac.get("remoteVtep") != vtep:
        return "zebra's MAC of G is not remote at {}: {}".format(vtep, mac)
    if (neigh or {}).get("type") != "remote" or neigh.get("remoteVtep") != vtep:
        return "zebra's neighbor G is not remote at {}: {}".format(vtep, neigh)
    if [(r.get("lladdr"), "extern_learn" in r) for r in rows] != [(G_MAC, True)]:
        return "the kernel's neighbor of G is not {} from zebra: {}".format(G_MAC, rows)
    if [r.get("dst") for r in fdb] != [vtep]:
        return "the kernel's FDB does not send G's MAC to {}: {}".format(vtep, fdb)
    return None


def _check_egress(tgen, vtep):
    """pe1's kernel sends a packet for 100.0.0.21 to vtep over the L3VNI
    SVI, and G answers h1's ping."""
    pe1 = tgen.gears["pe1"]
    rows = _sh_json(pe1, "ip -j route get {} vrf {}".format(TARGET, VRF))
    if [(r.get("gateway"), r.get("dev")) for r in rows] != [(vtep, L3_SVI)]:
        return "pe1 does not send {} to {} on {}: {}".format(TARGET, vtep, L3_SVI, rows)
    status, out, _ = tgen.net["h1"].cmd_status(
        "ping -c 1 -W 1 {}".format(TARGET), warn=False
    )
    if status != 0:
        return "h1 has no answer from {}: {}".format(TARGET, out)
    return None


def _check_at(tgen, vtep):
    "Every check of a step where G is behind vtep."
    pe1 = tgen.gears["pe1"]
    for check in (
        partial(_check_type5_unchanged, pe1),
        partial(_check_g_entries, pe1, vtep),
        partial(_check_tenant_route, pe1, vtep),
        partial(_check_egress, tgen, vtep),
    ):
        _, result = topotest.run_and_expect(check, None, count=60, wait=1)
        assert result is None, "G behind {}: {}".format(vtep, result)


def _place(tgen, host, up):
    "Bring the link of G's place host up or down at its PE."
    pe, port = PLACE[host]
    tgen.net[pe].cmd_raises(
        "ip link set dev {} {}".format(port, "up" if up else "down")
    )


def _speak(tgen, host):
    """Have G at host talk to its PE until the PE knows G as a local
    neighbor."""
    pe, _ = PLACE[host]
    gateway = "10.20.0.{}".format(pe[-1])

    def _known():
        tgen.net[host].cmd("ping -c 1 -W 1 {}".format(gateway))
        arp = _json(tgen.gears[pe], "show evpn arp-cache vni all json")
        neigh = arp.get("100", {}).get(G_IP) or {}
        if neigh.get("type") != "local":
            return "{} does not know G as local: {}".format(pe, neigh)
        return None

    _, result = topotest.run_and_expect(_known, None, count=30, wait=1)
    assert result is None, result


def test_the_configuration_loads():
    "frr.conf, its YANG section included, loaded without a refusal."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in PES:
        config_loads_ok(tgen.gears[rname])


def test_bgp_convergence():
    "The EVPN sessions come up and pe1 receives the type-5 route with G."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in PES:
        peers = {
            "10.0.0.{}".format(n): {"state": "Established"}
            for n in range(1, 4)
            if "pe{}".format(n) != rname
        }
        test_func = partial(
            topotest.router_json_cmp,
            tgen.gears[rname],
            "show bgp l2vpn evpn summary json",
            {"peers": peers},
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "{}: EVPN sessions down: {}".format(rname, result)

    pe1 = tgen.gears["pe1"]

    def _received():
        output = _json(pe1, "show bgp l2vpn evpn route detail type prefix json")
        paths = [
            path
            for route in output.get(TYPE5_RD, {}).values()
            if isinstance(route, dict)
            for paths in route.get("paths", [])
            for path in paths
        ]
        if not any(path.get("gatewayIP") == G_IP for path in paths):
            return "no type-5 route with the gateway IP {}: {}".format(G_IP, output)
        return None

    _, result = topotest.run_and_expect(_received, None, count=60, wait=1)
    assert result is None, result


def test_gateway_behind_pe2():
    """G speaks behind pe2: pe1 installs the prefix through pe2's VTEP and
    G answers there."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _speak(tgen, "ga")
    _first_type5["paths"] = _type5(tgen.gears["pe1"])
    assert _first_type5["paths"], "pe1 has no type-5 route of {}".format(PREFIX)
    _check_at(tgen, VTEP["pe2"])


def test_gateway_moves_to_pe3():
    """ga's link goes down and gb speaks behind pe3: pe1 moves the prefix
    to pe3's VTEP with G's entries, the type-5 route unchanged."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _place(tgen, "ga", False)
    _place(tgen, "gb", True)
    _speak(tgen, "gb")
    _check_at(tgen, VTEP["pe3"])


def test_gateway_withdrawn():
    """gb's link goes down and pe3 forgets G: pe1 has no resolver for the
    gateway IP, so no route of the prefix and no entry of G."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1 = tgen.gears["pe1"]
    _place(tgen, "gb", False)
    tgen.net["pe3"].cmd_raises("ip neigh del {} dev {}".format(G_IP, L2_SVI))

    for check in (
        partial(_check_type5_unchanged, pe1),
        partial(_check_g_entries, pe1, None),
        partial(_check_no_tenant_route, pe1),
    ):
        _, result = topotest.run_and_expect(check, None, count=60, wait=1)
        assert result is None, "G withdrawn: {}".format(result)


def test_gateway_restored():
    "gb's link comes up again and gb speaks: pe1 uses pe3's VTEP again."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _place(tgen, "gb", True)
    _speak(tgen, "gb")
    _check_at(tgen, VTEP["pe3"])


def test_rebuilt_state_equals_incremental_state():
    """pe1's state after the steps equals its state after a restart of zebra
    and bgpd and after a replay of zebra to bgpd, and zebra's installed
    entries are the kernel's."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    evpn_oracle.check(tgen.gears["pe1"], [])


def _resolve_gateway_ip(router, value):
    "pe1's domain resolve-gateway-ip set to value, or removed for None."
    if value is None:
        edit_ok(
            router, "remove", SERVICES + "/domain[name='dc']/evpn/resolve-gateway-ip"
        )
    else:
        edit_ok(
            router,
            "merge",
            SERVICES,
            {
                MODULE: {
                    "domain": [{"name": "dc", "evpn": {"resolve-gateway-ip": value}}]
                }
            },
        )


@pytest.mark.parametrize("value", [None, "disable"], ids=["unset", "disable"])
def test_resolve_gateway_ip_off(value):
    """With resolve-gateway-ip unset or disable, pe1 does not install the
    type-5 route through G, and keeps G's entries."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1 = tgen.gears["pe1"]
    _resolve_gateway_ip(pe1, value)
    for check in (
        partial(_check_no_tenant_route, pe1),
        partial(_check_g_entries, pe1, VTEP["pe3"]),
    ):
        _, result = topotest.run_and_expect(check, None, count=60, wait=1)
        assert result is None, "resolve-gateway-ip {}: {}".format(value, result)


def test_resolve_gateway_ip_enable():
    "resolve-gateway-ip enable again: pe1 installs the prefix through G."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _resolve_gateway_ip(tgen.gears["pe1"], "enable")
    _check_at(tgen, VTEP["pe3"])


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
