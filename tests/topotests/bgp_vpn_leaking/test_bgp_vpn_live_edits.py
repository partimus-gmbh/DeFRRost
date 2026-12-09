#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Three live edits of classic bgpd, each with the result of a cold start
with the same configuration.

r1 is a classic PE and the route reflector of r2 and r3 in IPv4 VPN, and
does not retain every VPN route. r2 sends the VPN route 10.99.1.0/24 (RD
65002:1, route-target 65001:301). GREEN exports its connected route
10.30.1.0/24 (RD 65001:3); r3 sees what r1 advertises of it. The base
instance has the import route-target 65001:301 configured, without
`import vpn`. BLUE, a VRF without devices, imports nothing at the start.

- The export next hop (`nexthop vpn export`): set, changed, removed and set
  again live, GREEN's route in r1's VPN table and at r3 has the next hop
  the policy names (r1's own address where it names none), as after a cold
  start.
- The base instance's import: `import vpn` brings r2's route into the
  default VRF's unicast table, `no import vpn` takes it out again, as a
  cold start without the import has it.
- The replay of the VPN peers: a route-target staged where nothing
  imports, then the import that wants r2's route: r1 sends r2 one
  ROUTE-REFRESH, for the import.
- Cold start: r1's daemons started again from what it wrote: the same next
  hops.
"""

import functools
import os

import pytest
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: live_edits_frr.conf and the run-time text"
    ),
]

CWD = os.path.dirname(os.path.realpath(__file__))

R2 = "10.0.12.2"
REMOTE_RD = "65002:1"
REMOTE_NET = "10.99.1.0/24"
GREEN_RD = "65001:3"
GREEN_NET = "10.30.1.0/24"
R1_TO_R3 = "10.0.13.1"
EXPORT_NH = "10.0.13.99"
EXPORT_NH_OTHER = "10.0.13.98"


def build_topo(tgen):
    "r1-eth0 towards r2 (s1), r1-eth1 towards r3 (s2)"
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")
    tgen.add_switch("s1").add_link(tgen.gears["r1"])
    tgen.gears["s1"].add_link(tgen.gears["r2"])
    tgen.add_switch("s2").add_link(tgen.gears["r1"])
    tgen.gears["s2"].add_link(tgen.gears["r3"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.run("ip link add GREEN type vrf table 30")
    r1.run("ip link set GREEN up")
    r1.run("ip link add green0 type dummy")
    r1.run("ip link set green0 master GREEN")
    r1.run("ip link set green0 up")
    r1.run("ip address add 10.30.1.1/24 dev green0")
    r1.run("ip link add BLUE type vrf table 20")
    r1.run("ip link set BLUE up")

    for rname in ["r1", "r2", "r3"]:
        tgen.gears[rname].load_frr_config(
            os.path.join(CWD, "{}/live_edits_frr.conf".format(rname))
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def expect(func, what, count=60):
    "Wait for func to answer None, else fail with what."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def routers():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]


def vpn_paths(router, rd, prefix):
    """The paths of prefix under rd in the VPN table of router ([] when
    none), None where bgpd did not answer (TopoRouter.vtysh_json())."""
    output = router.vtysh_json("show bgp ipv4 vpn rd {} {} json".format(rd, prefix))
    if output is None:
        return None
    return output.get(rd, {}).get("paths", [])


def configure(router, instance, *lines):
    "lines in IPv4 unicast of instance (a `router bgp` line) at router."
    return router.vtysh_cmd(
        "\n".join(
            ["configure terminal", instance, "address-family ipv4 unicast"]
            + list(lines)
        )
    )


def green(r1, *lines):
    return configure(r1, "router bgp 65001 vrf GREEN", *lines)


def blue(r1, *lines):
    return configure(r1, "router bgp 65001 vrf BLUE", *lines)


def base(r1, *lines):
    return configure(r1, "router bgp 65001", *lines)


def green_next_hop(r1, r3, next_hop):
    """A check: GREEN's route in r1's VPN table and at r3 has next_hop (None:
    none of the policy, r1 announces its own address)."""

    def check():
        paths = vpn_paths(r1, GREEN_RD, GREEN_NET)
        if paths is None or len(paths) != 1:
            return "r1 has {} paths of GREEN's route".format(paths and len(paths))
        self_mark = paths[0].get("announceNexthopSelf", False)
        if self_mark != (next_hop is None):
            return "r1: GREEN's route announces next hop self: {}".format(self_mark)
        if next_hop is not None:
            got = [nh.get("ip") for nh in paths[0].get("nexthops", [])]
            if got != [next_hop]:
                return "r1: GREEN's route has the next hops {}".format(got)
        paths = vpn_paths(r3, GREEN_RD, GREEN_NET)
        if paths is None or len(paths) != 1:
            return "r3 has {} paths of GREEN's route".format(paths and len(paths))
        got = [nh.get("ip") for nh in paths[0].get("nexthops", [])]
        want = [next_hop or R1_TO_R3]
        if got != want:
            return "r3: GREEN's route has the next hops {}, not {}".format(got, want)
        return None

    return check


def base_has(r1, present):
    "A check: r2's route in the default VRF's unicast table of r1, or not."

    def check():
        output = r1.vtysh_json("show bgp ipv4 unicast json")
        if output is None or "routes" not in output:
            return "r1 printed no table of the base"
        if (REMOTE_NET in output["routes"]) == present:
            return None
        return "r1's base {} {}".format("lacks" if present else "has", REMOTE_NET)

    return check


def zebra_lacks(r1):
    "A check: zebra's default VRF has no route of r2's prefix from BGP."
    output = r1.vtysh_json("show ip route {} json".format(REMOTE_NET))
    if output is None:
        return "zebra did not answer about {}".format(REMOTE_NET)
    for route in output.get(REMOTE_NET, []):
        if route.get("protocol") == "bgp":
            return "zebra has {} from bgp".format(REMOTE_NET)
    return None


def refreshes_to_r2(r1):
    """The ROUTE-REFRESH messages r1 sent r2, once r1's output queue toward
    r2 is empty: bgpd counts a message when it writes it, and a message it
    queued must be counted before the count says what it asked. None where
    bgpd did not show r2."""

    def drained():
        output = r1.vtysh_json("show bgp neighbors {} json".format(R2))
        if output is None or R2 not in output:
            return "r1 did not show its neighbor r2"
        depth = output[R2].get("messageStats", {}).get("depthOutq")
        return None if depth == 0 else "r1's queue toward r2 holds {}".format(depth)

    expect(drained, "r1's output toward r2")
    output = r1.vtysh_json("show bgp neighbors {} json".format(R2))
    if output is None or R2 not in output:
        return None
    return output[R2].get("messageStats", {}).get("routeRefreshSent")


def established(router, address):
    def check():
        output = router.vtysh_json("show bgp neighbors {} json".format(address))
        state = (output or {}).get(address, {}).get("bgpState")
        return None if state == "Established" else "{}: {}".format(address, state)

    return check


def test_start():
    "The sessions; GREEN's route at r3 with r1's address."
    r1, r2, r3 = routers()
    expect(established(r1, R2), "r1 to r2")
    expect(established(r1, "10.0.13.3"), "r1 to r3")
    expect(green_next_hop(r1, r3, None), "GREEN's route at the start")


def test_export_next_hop_live():
    """
    The export next hop set, changed, removed and set again: each time
    GREEN's route has the next hop of the policy, at r1 and at r3.
    """
    r1, _, r3 = routers()
    green(r1, "nexthop vpn export {}".format(EXPORT_NH))
    expect(green_next_hop(r1, r3, EXPORT_NH), "the export next hop set")

    green(r1, "nexthop vpn export {}".format(EXPORT_NH_OTHER))
    expect(green_next_hop(r1, r3, EXPORT_NH_OTHER), "the export next hop changed")

    green(r1, "no nexthop vpn export")
    expect(green_next_hop(r1, r3, None), "the export next hop removed")

    green(r1, "nexthop vpn export {}".format(EXPORT_NH))
    expect(green_next_hop(r1, r3, EXPORT_NH), "the export next hop set again")


def test_replay_by_interest():
    """
    A route-target staged in GREEN, which imports nothing, changes no
    interest; BLUE's import of 65001:301 does. r1 sends r2 no
    ROUTE-REFRESH for the staged target, and exactly one once BLUE has
    r2's route. bgpd asks the peers before the command returns, so the
    count read after a command (refreshes_to_r2()) holds what it asked.
    """
    r1, _, _ = routers()
    before = refreshes_to_r2(r1)
    assert before is not None, "r1 did not show its neighbor r2"
    green(r1, "rt vpn import 65001:777")
    got = refreshes_to_r2(r1)
    assert got == before, "the staged target: {} refreshes to r2, not {}".format(
        got, before
    )
    blue(r1, "rt vpn import 65001:301", "import vpn")

    def blue_has():
        output = r1.vtysh_json("show bgp vrf BLUE ipv4 unicast json")
        if output is None or "routes" not in output:
            return "r1 printed no table of BLUE"
        if REMOTE_NET in output["routes"]:
            return None
        return "BLUE lacks {}".format(REMOTE_NET)

    expect(blue_has, "r2's route in BLUE")
    got = refreshes_to_r2(r1)
    assert got == before + 1, "r1 sent r2 {} refreshes, not {}".format(got, before + 1)

    blue(r1, "no import vpn", "no rt vpn import")
    green(r1, "no rt vpn import")


def test_base_import_and_back():
    """
    The base instance imports r2's route (65001:301) and stops: the route
    is in its unicast table, then neither there nor in zebra, as a cold
    start without the import.
    """
    r1, _, _ = routers()
    base(r1, "import vpn")
    expect(base_has(r1, True), "r2's route in the base")

    base(r1, "no import vpn")
    expect(base_has(r1, False), "r2's route left in the base after no import vpn")
    expect(functools.partial(zebra_lacks, r1), "r2's route left in zebra")


def test_cold_start():
    """
    r1 writes its configuration and its daemons start again from it:
    GREEN's route with the export next hop set last, at r1 and at r3; the
    base without r2's route.
    """
    r1, _, r3 = routers()
    assert "[OK]" in r1.vtysh_cmd("write memory")
    r1.stop()
    # the VRFs and their addresses are the test's, not configuration
    r1.net.skip_remove_ips = True
    r1.start()
    expect(established(r1, R2), "r1 to r2 after the cold start", 90)
    expect(established(r1, "10.0.13.3"), "r1 to r3 after the cold start", 90)
    expect(green_next_hop(r1, r3, EXPORT_NH), "GREEN's route after the cold start")
    expect(base_has(r1, False), "the base after the cold start")


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
