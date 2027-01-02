#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
r"""
The exports of the default instance, their label and the loopback.

   cust -- r2 (AS 65002) ---- r1 (AS 65001) ---- r3 (AS 65001)
              192.168.1.0/24         192.168.2.0/24, IPv4 unicast
              IPv4 VPN               192.168.3.0/24, an RPKI cache for the
                                     VRF other of r1

The default instance of r1 exports to the VPN with label 105, and cust of r2
imports. zebra has that label only while the loopback of r1 is up, so an
export is valid only then. r1 starts with its loopback down, as a network
namespace does.

10.9.1.0/24 is a network of r1. 10.8.0.0/24 is r3's, with the next hop
10.7.7.7, which r1 resolves by a static route. The link of r1 and r3 has
192.168.5.0/24 too, for another way to it.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import static_model, topotest
from lib.common_config import shutdown_bringup_interface_in_kernel
from lib.in_memory import InMemory
from lib.mgmt_edit import edit_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

LABEL = 105
NETWORK = "10.9.1.0/24"
LEARNED = "10.8.0.0/24"
UNICAST = "/frr-bgp:bgp/address-family/ipv4-unicast"
RPKI = "/frr-bgp:bgp/frr-bgp-rpki:rpki"
CACHE_PORT = 15432


def build_topo(tgen):
    "The topology above."
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
    for number, names in enumerate(
        (("r1", "r2"), ("r1", "r3"), ("r1", "r3"), ("r1",), ("r2",), ("r3",)), 1
    ):
        switch = tgen.add_switch("s%d" % number)
        for name in names:
            switch.add_link(tgen.gears[name])


def add_vrf(router, name, port):
    "The device of a VRF, up, with one port."
    router.cmd_raises("ip link add %s type vrf table 1001" % name)
    shutdown_bringup_interface_in_kernel(router.tgen, router.name, name, True)
    router.cmd_raises("ip link set %s master %s" % (port, name))


def setup_module(mod):
    "Start the routers, r1 with its loopback down."
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    gears = tgen.gears
    add_vrf(gears["r1"], "other", "r1-eth2")
    add_vrf(gears["r2"], "cust", "r2-eth1")
    for name in ("r1", "r2"):
        gears[name].cmd_raises("echo 100000 > /proc/sys/net/mpls/platform_labels")
        gears[name].cmd_raises("echo 1 > /proc/sys/net/mpls/conf/%s-eth0/input" % name)
    loopback(gears["r1"], "down")
    for name in ("r1", "r2", "r3"):
        options = "--model -M rpki" if name == "r1" else "--model"
        gears[name].load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", options)]
        )
    tgen.start_router()


def teardown_module():
    "Stop everything."
    get_topogen().stop_topology()


@pytest.fixture(name="gears", autouse=True)
def fixture_gears():
    "The routers, none of which failed."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears


def wait_for(check, what, count=20):
    """Run check once a second until it answers None, at most count times.
    Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


def show(router, cmd):
    "The JSON answer to cmd."
    return json.loads(router.vtysh_cmd(cmd))


def loopback(router, state):
    "Set the loopback of router up or down."
    router.cmd_raises("ip link set lo %s" % state)


def loopback_known(router, state):
    "Wait until zebra, which tells bgpd, has the loopback in this state."

    def check():
        got = show(router, "show interface lo json")["lo"]["administrativeStatus"]
        return None if got == state else got

    wait_for(check, "zebra has the loopback not %s" % state)


def imported(router, prefix):
    "None when cust of r2 has one path of prefix, valid, else what it has."
    cmd = "show bgp vrf cust ipv4 unicast %s json" % prefix
    paths = show(router, cmd).get("paths", [])
    if len(paths) == 1 and paths[0].get("valid"):
        return None
    return paths or "no path"


def absent(router, prefix):
    "None when cust of r2 has no path of prefix, else its paths."
    cmd = "show bgp vrf cust ipv4 unicast %s json" % prefix
    return show(router, cmd).get("paths") or None


def exported(router, prefix):
    "Whether r1 has a valid export of prefix."
    table = show(router, "show bgp ipv4 vpn rd 65001:1 %s json" % prefix)
    paths = table.get("65001:1", table).get("paths", [])
    return any(path.get("valid") for path in paths)


def in_lfib(router):
    "Whether the kernel of r1 forwards the label."
    routes = json.loads(router.cmd_raises("ip -j -f mpls route show") or "[]")
    return any(str(route["dst"]) == str(LABEL) for route in routes)


def forwarded(router, address):
    "None when a packet of cust to address is answered, else what ping says."
    out = router.cmd("ping -I cust -c 1 -W 1 %s" % address)
    return None if " 0% packet loss" in out else out


def network(router, present):
    "One commit: r1 originates its network, or stops it."
    path = vrf_xpath("default", UNICAST + "/network[prefix='%s']" % NETWORK)
    if present:
        edit_ok(router, "merge", path, {"frr-bgp:network": [{"prefix": NETWORK}]})
    else:
        edit_ok(router, "delete", path)


def works(gears, prefix, address):
    "cust imports prefix, r1 forwards its label, and address answers."
    wait_for(lambda: imported(gears["r2"], prefix), "no valid import of " + prefix)
    wait_for(
        lambda: None if in_lfib(gears["r1"]) else "no such label",
        "r1 announced label %d and does not forward it" % LABEL,
        5,
    )
    wait_for(lambda: forwarded(gears["r2"], address), "no answer of " + address)


def sessions_are_up(r1):
    "r1 has its session to r2 and the route of r3."

    def check():
        peers = show(r1, "show bgp ipv4 vpn summary json").get("peers", {})
        if peers.get("192.168.1.2", {}).get("state") != "Established":
            return peers
        paths = show(r1, "show bgp ipv4 unicast %s json" % LEARNED).get("paths", [])
        return None if paths and paths[0].get("valid") else paths or "no path"

    wait_for(check, "r1 has no session to r2, or no route of r3", 60)


def test_loopback_is_down_at_the_start(gears):
    """The sessions are there, and r1 forwards no label. r3's route is
    exported, not valid: cust does not get it."""
    r1, r2 = gears["r1"], gears["r2"]
    loopback_known(r1, "down")
    sessions_are_up(r1)
    assert not exported(r1, LEARNED), "an export is valid without its label"
    assert absent(r2, LEARNED) is None, "r2 has a route whose label r1 has not"
    assert not in_lfib(r1), "r1 forwards the label while its loopback is down"


def test_one_route_after_the_loopback_came_up(gears):
    "The first route of r1 comes when the loopback is up: its packets arrive."
    r1 = gears["r1"]
    loopback(r1, "up")
    loopback_known(r1, "up")
    network(r1, True)
    works(gears, NETWORK, "10.9.1.1")


def test_loopback_goes_down_and_comes_up(gears):
    """No route is announced while r1 does not forward the label, and each is
    back with it."""
    r1, r2 = gears["r1"], gears["r2"]
    loopback(r1, "up")
    network(r1, True)
    sessions_are_up(r1)
    works(gears, NETWORK, "10.9.1.1")
    works(gears, LEARNED, "10.8.0.1")
    loopback(r1, "down")
    try:
        loopback_known(r1, "down")
        for prefix in (NETWORK, LEARNED):
            wait_for(
                lambda prefix=prefix: absent(r2, prefix),
                "r2 has a route whose label r1 does not forward",
            )
        assert not in_lfib(r1), "r1 forwards the label while its loopback is down"
    finally:
        loopback(r1, "up")
    works(gears, NETWORK, "10.9.1.1")
    works(gears, LEARNED, "10.8.0.1")


def rpki_of_other(r1, r3):
    """A cache on r3 for the VRF other: its first answers are no answers for
    the default instance, but every export that reads RPKI is decided again.
    Returns what ends it."""
    files = InMemory(os.path.join(r3.tgen.logdir, r3.name))
    base = files.path("cache")
    with open(base + ".table", "w", encoding="ascii") as table:
        table.write("65530 10.250.0.0/24\n")
    script = os.path.join(CWD, "../bgp_vpnv4_import_inputs/rtr_cache.py")
    server = r3.popen(
        ["python3", script, base + ".log", str(CACHE_PORT), base + ".table"]
    )

    def end():
        server.kill()
        server.wait()
        files.keep()

    cache = {"host": "192.168.3.3", "tcp": {"port": CACHE_PORT}, "preference": 1}
    data = {"polling-period": 1, "retry-interval": 1, "cache": [cache]}
    edit_ok(r1, "merge", vrf_xpath("other", RPKI), {"frr-bgp-rpki:rpki": data})

    def check():
        got = show(r1, "show rpki prefix-table vrf other json").get("prefixes", [])
        return None if len(got) == 1 else got

    try:
        wait_for(check, "other has no answers of its cache", 30)
    except BaseException:
        end()
        raise
    return end


def test_next_hop_answers_while_the_loopback_is_down(gears):
    """The loopback is down, the cache of another VRF answers, then the next
    hop of r3's route is resolved another way, with the same metric. The
    route is not announced again: r1 does not forward its label."""
    r1, r2, r3 = gears["r1"], gears["r2"], gears["r3"]
    loopback(r1, "up")
    sessions_are_up(r1)
    works(gears, LEARNED, "10.8.0.1")
    loopback(r1, "down")
    end_cache = None
    try:
        loopback_known(r1, "down")
        end_cache = rpki_of_other(r1, r3)
        wait_for(lambda: absent(r2, LEARNED), "r2 has a route without a label")
        static_model.lines_ok(r1, "ip route 10.7.7.7/32 192.168.5.3")

        def two_ways():
            entry = show(r1, "show bgp nexthop 10.7.7.7 json")
            text = json.dumps(entry)
            return None if "192.168.5.3" in text else entry

        wait_for(two_ways, "bgpd has no new answer for the next hop")
        assert not in_lfib(r1), "r1 forwards the label while its loopback is down"
        assert not exported(r1, LEARNED), "the export is valid without its label"
        assert absent(r2, LEARNED) is None, "r2 has a route without a label"
    finally:
        loopback(r1, "up")
        static_model.lines_ok(r1, "no ip route 10.7.7.7/32 192.168.5.3")
        edit_ok(r1, "remove", vrf_xpath("other", RPKI))
        if end_cache:
            end_cache()
    works(gears, LEARNED, "10.8.0.1")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
