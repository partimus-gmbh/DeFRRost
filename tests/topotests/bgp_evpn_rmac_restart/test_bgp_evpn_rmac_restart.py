#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The router MAC of several VTEPs after a graceful restart of bgpd, while which
one of the VTEPs left.

Three VTEPs have one router MAC, as leaves do that have the same MAC address
on their SVI of the L3VNI, and one Ethernet segment with one host. The router
under test has the L3VNI of their tenant: the kernel has a neighbor for each
VTEP and one row of the router MAC on the VXLAN device, which points to one of
them. The host's route goes to the group of the segment, so bgpd's word alone
holds the VTEPs in zebra. bgpd restarts gracefully, zebra keeps what it has. A
VTEP leaves in the meantime, and bgpd names the ones that are there again. Then
zebra ends the next hop of the one that bgpd did not name.

From then on the row points to a VTEP that is there: after one withdraws its
routes to the one that is left, and it goes with the last one.

r4 has IPv4 VTEPs, r6 IPv6 ones. The VTEPs are routes of ExaBGP.
"""

import functools
import json
import os
import signal
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib import exabgp6_peer, topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

ROUTERS = ("r4", "r6")
ASN = 65000
L3VNI = 1000
L2VNI = 100
DEVICE = "vx%d" % L3VNI
SOURCE = {"r4": "10.0.4.1", "r6": "2001:db8:6::1"}
# the first one, the lowest address, leaves while bgpd is away
VTEPS = {
    "r4": ["10.0.4.11", "10.0.4.12", "10.0.4.13"],
    "r6": ["2001:db8:6::11", "2001:db8:6::12", "2001:db8:6::13"],
}
RMAC = "02:aa:00:00:00:44"
ESI = "03:44:38:39:ff:ff:01:00:00:01"
HOST_MAC = "02:aa:00:00:01:05"
HOST = "10.100.0.5"
both_families = pytest.mark.parametrize("name", ROUTERS)

injectors = {}


def _session(name):
    "The two addresses of the BGP session of the router name."
    return "10.0.%s.1" % name[1], "10.0.%s.9" % name[1]


def build_topo(tgen):
    "Each router with an injector of its own on one link."
    for name in ROUTERS:
        local, injector = _session(name)
        tgen.add_router(name)
        tgen.add_host("inj" + name[1], injector + "/24", "via " + local)
        tgen.add_link(
            tgen.gears[name],
            tgen.gears["inj" + name[1]],
            "%s-eth0" % name,
            "inj%s-eth0" % name[1],
        )


def _vni_lines(name, vni):
    "The commands that make the bridge, an SVI of the tenant, and the VXLAN device."
    return (
        "ip link add br%d type bridge stp_state 0" % vni,
        "ip link set br%d addrgenmode none" % vni,
        "ip link set br%d master tenant" % vni,
        "ip link set br%d up" % vni,
        "ip link add vx%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, SOURCE[name]),
        "ip link set vx%d master br%d addrgenmode none" % (vni, vni),
        "bridge link set dev vx%d learning off" % vni,
        "ip link set vx%d up" % vni,
    )


def setup_module(mod):
    "The VXLAN devices of the bridge domain and the L3VNI on each router, start FRR."
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for name in ROUTERS:
        router = tgen.gears[name]
        for command in (
            (
                "ip link add tenant type vrf table 1001",
                "ip link set tenant up",
            )
            + _vni_lines(name, L2VNI)
            + _vni_lines(name, L3VNI)
        ):
            router.cmd_raises(command)
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()

    for name in ROUTERS:
        local, injector = _session(name)
        injectors[name] = exabgp6_peer.Peer(
            tgen.gears["inj" + name[1]],
            tgen.logdir,
            "exabgp-%s" % name,
            injector,
            [local],
            manual_eor=True,
        )


def teardown_module(_mod):
    for injector in injectors.values():
        injector.stop()
    get_topogen().stop_topology()


def _router(name):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears[name]


def _expect(check, want, what, count=60):
    _, got = topotest.run_and_expect(check, want, count=count, wait=1)
    assert got == want, "%s: %s, not %s" % (what, got, want)


# what the VTEPs send


def _routes(vteps):
    """Of each VTEP the A-D routes of the segment, for the segment and for the
    bridge domain, and the host's MAC/IP route."""
    targets = wire.rt_ec(ASN, L2VNI) + wire.rt_ec(ASN, L3VNI)
    routes = []
    for vtep in vteps:
        rd = "10.255.0.%s:1" % vtep[-2:]
        segment = wire.type1_nlri(rd, wire.esi_bytes(ESI), wire.MAX_ET, 0)
        domain = wire.type1_nlri(rd, wire.esi_bytes(ESI), 0, L2VNI)
        host = wire.type2_nlri(
            rd,
            HOST_MAC,
            HOST,
            label1=L2VNI,
            label2=L3VNI,
            esi=wire.esi_bytes(ESI),
        )
        communities = targets + wire.encap_ec()
        routes += [
            {
                "rd": rd,
                "nlri": segment.hex(),
                "ecom": (communities + wire.esi_label_ec()).hex(),
                "nexthop": vtep,
            },
            {
                "rd": rd,
                "nlri": domain.hex(),
                "ecom": (wire.rt_ec(ASN, L2VNI) + wire.encap_ec()).hex(),
                "nexthop": vtep,
            },
            {
                "rd": rd,
                "nlri": host.hex(),
                "ecom": (communities + wire.router_mac_ec(RMAC)).hex(),
                "nexthop": vtep,
            },
        ]
    return routes


def _send(name, vteps):
    "The routes of vteps alone, by updates of the session that is there."
    injector = injectors[name]
    text = json.dumps(_routes(vteps))
    loaded = injector.routes + ".loaded"
    with open(injector.routes, "w", encoding="utf-8") as f:
        f.write(text)
    if os.path.exists(loaded):
        os.unlink(loaded)
    injector.proc.send_signal(signal.SIGUSR1)
    _expect(lambda: os.path.exists(loaded), True, "ExaBGP reads its routes")


# what the router has


def _received(router, name):
    "The number of EVPN routes bgpd has from the injector."
    out = router.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    return out.get("peers", {}).get(_session(name)[1], {}).get("pfxRcd")


def _next_hops(router):
    "The next hops of the L3VNI in zebra."
    out = router.vtysh_cmd("show evpn next-hops vni %d json" % L3VNI, isjson=True)
    return sorted(
        value["nexthopIp"]
        for value in out.values()
        if isinstance(value, dict) and value.get("routerMac") == RMAC
    )


def _rows(router):
    "The VTEPs of the router MAC's rows on the VXLAN device, read from the kernel."
    rows = json.loads(router.cmd_raises("bridge -j fdb show dev %s" % DEVICE))
    return [row["dst"] for row in rows if row["mac"] == RMAC and "dst" in row]


def _installed(router, name, vteps):
    "None where vteps are the next hops and the router MAC's row points to one."
    next_hops, rows = _next_hops(router), _rows(router)
    if next_hops == vteps and len(rows) == 1 and rows[0] in vteps:
        return None
    return "%s: next hops %s, router MAC to %s" % (name, next_hops, rows)


# the tests


def test_the_configuration_loads():
    for name in ROUTERS:
        config_loads_ok(_router(name))


@both_families
def test_router_mac_after_restart(name):
    """The first VTEP leaves while bgpd is away. Then the last one leaves, comes
    back and leaves again, and the one between them leaves in the end."""
    router = _router(name)
    first, second, last = VTEPS[name]
    others = [second, last]
    installed = functools.partial(_installed, router, name)

    injectors[name].start(_routes(VTEPS[name]))
    injectors[name].end_of_rib()
    _expect(functools.partial(installed, VTEPS[name]), None, "three VTEPs", count=90)
    # the sweep knows the time of an entry in seconds, one of the second in
    # which bgpd went is not old
    there = time.monotonic()
    _expect(lambda: time.monotonic() - there > 2, True, "the next hops age")

    kill_router_daemons(get_topogen(), name, ["bgpd"], save_config=False)
    # the neighbor stays: one that is new says in its OPEN that it restarted,
    # and bgpd waits for no End-of-RIB of it (RFC 4724 4.1)
    _send(name, others)
    start_router_daemons(get_topogen(), name, ["bgpd"])
    received = functools.partial(_received, router, name)
    _expect(received, len(_routes(others)), "the routes bgpd has", count=90)
    assert _next_hops(router) == VTEPS[name], "zebra keeps them until bgpd is done"
    injectors[name].end_of_rib()
    _expect(functools.partial(installed, others), None, "%s left" % first, count=180)

    # the row goes to the one that came last
    for there in ([second], others, [second], []):
        _send(name, there)
        _expect(functools.partial(_next_hops, router), there, "the next hops")
        _expect(functools.partial(_rows, router), there[-1:], "the router MAC")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
