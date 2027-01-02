# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The two routers of the tests of a VRF add that contradicts what a daemon
remembers, the kernel's VRF devices of r1, and what the tests look at.

    r1-eth0 (RED, table 10)  --- r2-eth0 (RED)   r2-eth2 (RED)
    r1-eth1 (BLUE, table 20) --- r2-eth1 (BLUE)  r2-eth3 (BLUE)

r1 has of each tenant one route of BGP, of OSPF, of OSPFv3 and a static one.
Its configuration never changes: RED, BLUE and GREEN, which has a static
route and no device unless a test makes one.
"""

import json
import os

from lib import topotest
from lib.topogen import Topogen
from lib.vrf_contradiction import ENDING, lines_since, log_sizes, pids

CWD = os.path.dirname(os.path.realpath(__file__))

# clients of zebra without state per VRF
STAYING = ["ldpd", "pathd", "fabricd"]

BGP_RED, BGP_BLUE = "10.1.1.0/24", "10.2.1.0/24"
STATIC_RED, STATIC_BLUE, STATIC_GREEN = "10.1.3.0/24", "10.2.3.0/24", "10.3.3.0/24"
RED = {BGP_RED, "10.1.2.0/24", STATIC_RED, "fd00:1:2::/64"}
BLUE = {BGP_BLUE, "10.2.2.0/24", STATIC_BLUE, "fd00:2:2::/64"}
WATCHED = RED | BLUE | {STATIC_GREEN}

TABLES = (10, 11, 20, 30)


def build(module, r1_daemons):
    "The started topology, r1 with r1_daemons beside zebra and mgmtd."

    def topology(tgen):
        r1, r2 = tgen.add_router("r1"), tgen.add_router("r2")
        for name in ("s1", "s2"):
            switch = tgen.add_switch(name)
            switch.add_link(r1)
            switch.add_link(r2)
        for name in ("s3", "s4"):
            tgen.add_switch(name).add_link(r2)

    tgen = Topogen(topology, module)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for node in (r1, r2):
        node.cmd_raises("sysctl -w net.ipv4.udp_l3mdev_accept=0")
        node.cmd_raises("sysctl -w net.ipv6.conf.all.keep_addr_on_down=1")
    kernel_vrfs(r1)
    for vrf, table, ports in (
        ("RED", 10, ("r2-eth0", "r2-eth2")),
        ("BLUE", 20, ("r2-eth1", "r2-eth3")),
    ):
        vrf_device(r2, vrf, table, *ports)
    # the harness knows how to start it, its table of daemons does not name it
    r1.net.daemons.setdefault("fabricd", 0)
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        daemons=["zebra", "mgmtd"] + [with_options(d) for d in r1_daemons],
    )
    r2.load_frr_config(
        os.path.join(CWD, "r2/frr.conf"),
        daemons=["zebra", "mgmtd"]
        + [with_options(d) for d in ("bgpd", "staticd", "ospfd", "ospf6d")],
    )
    tgen.start_router()
    return tgen


def with_options(daemon):
    return ("bgpd", "--model") if daemon == "bgpd" else daemon


def vrf_device(node, vrf, table, *ports):
    "Make the kernel's VRF device vrf with its ports."
    node.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    node.cmd_raises("ip link set %s up" % vrf)
    for port in ports:
        node.cmd_raises("ip link set %s master %s" % (port, vrf))


def kernel_vrfs(r1):
    "Only RED and BLUE, new devices with their ports and empty tables."
    for link in r1.cmd_raises("ip -br link show type vrf").splitlines():
        r1.cmd_raises("ip link del %s" % link.split()[0])
    for table in TABLES:
        r1.cmd("ip route flush table %d; ip -6 route flush table %d" % (table, table))
    vrf_device(r1, "RED", 10, "r1-eth0")
    vrf_device(r1, "BLUE", 20, "r1-eth1")


def expect(fn, *args, count=60):
    "Run fn(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=count, wait=1)
    assert result is None, result


def kernel_routes(r1):
    "{table: the watched prefixes the kernel has in it}, tables without one left out."
    found = {}
    for table in TABLES:
        routes = []
        for family in ("-4", "-6"):
            # a table nobody has used yet is an error, not an empty list
            out = r1.cmd("ip -j %s route show table %d 2>/dev/null" % (family, table))
            routes += json.loads(out) if out.strip() else []
        prefixes = {route["dst"] for route in routes} & WATCHED
        if prefixes:
            found[table] = prefixes
    return found


def check_routes(r1, wanted):
    found = kernel_routes(r1)
    return None if found == wanted else "routes %s, not %s" % (found, wanted)


def zebra_away(r1):
    r1.killDaemons(["zebra"])


def zebra_back(r1):
    r1.startDaemons(["zebra"])


def fresh(r1, daemons, wanted=None):
    """r1 as it started: the kernel's first VRFs, every daemon with empty state
    and all routes."""
    r1.killDaemons([d for d in ["zebra"] + daemons if d in pids(r1)])
    kernel_vrfs(r1)
    r1.startDaemons(["zebra"] + daemons)
    expect(check_routes, r1, wanted or {10: RED, 20: BLUE})


def start_again(r1, daemons, wanted):
    """New processes take zebra's VRFs, and keep them over one more restart of
    zebra."""
    sizes = log_sizes(r1, daemons)
    r1.startDaemons(daemons)
    expect(check_routes, r1, wanted)
    before = pids(r1)
    zebra_away(r1)
    zebra_back(r1)
    expect(check_routes, r1, wanted)
    after = pids(r1)
    assert {d: after.get(d) for d in daemons} == {d: before[d] for d in daemons}
    for daemon in daemons:
        assert lines_since(r1, daemon, sizes) == [], daemon
