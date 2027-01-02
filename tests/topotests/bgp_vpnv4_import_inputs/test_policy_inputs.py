#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the policy of an import or an export reads changes, the route does not:
the group of a neighbor, the default local preference and the RPKI answers.
The copies follow, also where the route came
from a neighbor of another instance than the one that has the policy. A
target without a map, or with a map that does not read the input, keeps its
import.

inputs_lib.py has the topology.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from bgp_vpnv4_import_inputs.inputs_lib import (
    PORT,
    absent,
    build_topo,
    converged,
    imported,
    leak_again,
    network,
    show,
    start,
    vpn_paths,
    vrf_paths,
    wait_for,
)
from lib import topotest
from lib.in_memory import InMemory
from lib.mgmt_edit import edit_ok, vrf_xpath
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "The topology of inputs_lib.py, converged."
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen(build_topo, request.module.__name__)
    if not tgen.hasmpls:
        pytest.skip("MPLS is not available")
    start(tgen)
    converged(tgen)
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def pe1(tgen):
    "The router all is about. One failed case does not skip the next."
    return tgen.gears["pe1"]


def group(router, vrf, address, name):
    "Put the neighbor address of vrf into the group name, or in none."
    path = vrf_xpath(vrf, "/frr-bgp:bgp/neighbor[address='%s']" % address)
    if name:
        edit_ok(
            router,
            "merge",
            path,
            {"frr-bgp:neighbor": [{"address": address, "group": name}]},
        )
    else:
        edit_ok(router, "delete", path + "/group")


def add_group(router, vrf):
    "The group GOLD of a tenant, without settings."
    path = vrf_xpath(vrf, "/frr-bgp:bgp/group[name='GOLD']")
    edit_ok(router, "merge", path, {"frr-bgp:group": [{"name": "GOLD"}]})


def local_preference(router, vrf, value):
    "The default local preference of vrf, or none."
    path = vrf_xpath(vrf, "/frr-bgp:bgp")
    if value:
        edit_ok(
            router, "merge", path, {"frr-bgp:bgp": {"default-local-preference": value}}
        )
    else:
        edit_ok(router, "delete", path + "/default-local-preference")


def untouched(router, prefix):
    "The targets whose policy does not read the input have prefix."
    for vrf in ("t-plain", "t-other"):
        wait_for(
            lambda v=vrf: imported(router, v, prefix), "%s lost %s" % (vrf, prefix)
        )


def test_vpn_neighbor_joins_group(pe1):
    "t-peer imports the routes of GOLD: pe2 becomes a member."
    assert absent(pe1, "t-peer", "10.2.0.0/24") is None
    group(pe1, "default", "192.168.0.2", "GOLD")
    try:
        wait_for(
            lambda: imported(pe1, "t-peer", "10.2.0.0/24"),
            "no import of a route whose neighbor joined the group",
        )
        untouched(pe1, "10.2.0.0/24")
    finally:
        group(pe1, "default", "192.168.0.2", None)


def test_vpn_neighbor_leaves_group(pe1):
    "pe3 is no member of GOLD any more."
    wait_for(lambda: imported(pe1, "t-peer", "10.3.0.0/24"), "pe3 is in GOLD")
    group(pe1, "default", "192.168.0.3", None)
    try:
        wait_for(
            lambda: absent(pe1, "t-peer", "10.3.0.0/24"),
            "import of a route whose neighbor left the group",
        )
        untouched(pe1, "10.3.0.0/24")
    finally:
        group(pe1, "default", "192.168.0.3", "GOLD")


def test_vpn_neighbor_group_ipv6(pe1):
    "The same for a route of IPv6 VPN: pe2 joins GOLD and leaves it."
    prefix = "2001:db8:2::/48"
    wait_for(lambda: imported(pe1, "t-plain", prefix), "no import without a map")
    assert absent(pe1, "t-peer", prefix) is None
    group(pe1, "default", "192.168.0.2", "GOLD")
    try:
        wait_for(
            lambda: imported(pe1, "t-peer", prefix),
            "no import of a route whose neighbor joined the group",
        )
    finally:
        group(pe1, "default", "192.168.0.2", None)
    wait_for(
        lambda: absent(pe1, "t-peer", prefix),
        "import of a route whose neighbor left the group",
    )


@pytest.mark.parametrize(
    "source,address,target",
    [("red", "10.0.1.2", "t-peer"), ("exp-inst", "10.0.4.2", "t-inst")],
)
def test_vrf_neighbor_joins_and_leaves_group(pe1, source, address, target):
    """The neighbor of the VRF a route was exported from joins GOLD: import
    vpn from red, import from the instance exp-inst."""
    add_group(pe1, source)
    assert absent(pe1, target, "10.9.0.0/24") is None
    group(pe1, source, address, "GOLD")
    try:
        wait_for(
            lambda: imported(pe1, target, "10.9.0.0/24"),
            "no import of a route whose neighbor joined the group",
        )
    finally:
        group(pe1, source, address, None)
    wait_for(
        lambda: absent(pe1, target, "10.9.0.0/24"),
        "import of a route whose neighbor left the group",
    )


def test_export_when_neighbor_joins_group(pe1):
    "exp-peer exports the routes of GOLD: ce1 becomes a member."
    add_group(pe1, "exp-peer")
    assert vpn_paths(pe1, "65001:8", "10.9.0.0/24") == []
    group(pe1, "exp-peer", "10.0.2.2", "GOLD")
    try:
        wait_for(
            lambda: None if vpn_paths(pe1, "65001:8", "10.9.0.0/24") else "no path",
            "no export of a route whose neighbor joined the group",
        )
    finally:
        group(pe1, "exp-peer", "10.0.2.2", None)


def test_export_when_neighbor_leaves_group(pe1):
    "ce1, a member of GOLD when the export was decided, leaves it."
    add_group(pe1, "exp-peer")
    group(pe1, "exp-peer", "10.0.2.2", "GOLD")
    leak_again(pe1, "exp-peer", "export-to-vpn")
    try:
        wait_for(
            lambda: None if vpn_paths(pe1, "65001:8", "10.9.0.0/24") else "no path",
            "a member's route is not exported",
        )
    finally:
        group(pe1, "exp-peer", "10.0.2.2", None)
    wait_for(
        lambda: vpn_paths(pe1, "65001:8", "10.9.0.0/24") or None,
        "export of a route whose neighbor left the group",
    )


@pytest.mark.parametrize(
    "source,prefix", [("default", "10.2.0.0/24"), ("red", "10.9.0.0/24")]
)
def test_default_local_preference(pe1, source, prefix):
    """t-lp adds 10 to the local preference. The routes have none, so it adds
    to the default of the instance whose neighbor sent them."""
    wait_for(lambda: imported(pe1, "t-lp", prefix, locPrf=110), "the default is 100")
    local_preference(pe1, source, 200)
    try:
        wait_for(
            lambda: imported(pe1, "t-lp", prefix, locPrf=210),
            "import with the default local preference of before",
        )
        untouched(pe1, prefix)
    finally:
        local_preference(pe1, source, None)
    wait_for(
        lambda: imported(pe1, "t-lp", prefix, locPrf=110),
        "import after the default local preference is unset",
    )


def test_default_local_preference_unset(pe1):
    "An import that was decided with a configured default returns to 100."
    local_preference(pe1, "default", 300)
    leak_again(pe1, "t-lp", "import-from-vpn")
    try:
        wait_for(
            lambda: imported(pe1, "t-lp", "10.2.0.0/24", locPrf=310),
            "a new import does not read the configured default",
        )
    finally:
        local_preference(pe1, "default", None)
    wait_for(
        lambda: imported(pe1, "t-lp", "10.2.0.0/24", locPrf=110),
        "import with a default local preference that is unset",
    )


def test_default_local_preference_in_export(pe1):
    "The export map of exp-lp adds 10 in the same way."

    def exported(value):
        paths = vpn_paths(pe1, "65001:7", "10.9.0.0/24")
        if len(paths) != 1:
            return "%d paths" % len(paths)
        return topotest.json_cmp(paths[0], {"locPrf": value})

    wait_for(lambda: exported(110), "the default is 100")
    local_preference(pe1, "exp-lp", 200)
    try:
        wait_for(
            lambda: exported(210), "export with the default local preference of before"
        )
    finally:
        local_preference(pe1, "exp-lp", None)


class Cache:
    "An RPKI cache on a router, and pe1 as its client in one instance."

    def __init__(self, router, pe1, vrf, address, number=1):
        self.router, self.pe1, self.vrf, self.address = router, pe1, vrf, address
        self.dir = os.path.join(router.tgen.logdir, router.name)
        self.name = "rpki%d" % number
        self.table = os.path.join(self.dir, self.name + ".table")
        self.files = None
        self.port = PORT + number - 1
        self.server = None

    def another(self):
        "A second cache on the same router, not configured."
        return Cache(self.router, self.pe1, self.vrf, self.address, 2)

    def set(self, *prefixes):
        "The table says that each prefix belongs to AS 65530, and nothing else."
        with open(self.table + ".new", "w", encoding="ascii") as f:
            f.write("".join("65530 %s\n" % prefix for prefix in prefixes))
        os.rename(self.table + ".new", self.table)

    def serve(self):
        "Start the cache."
        script = os.path.join(CWD, "rtr_cache.py")
        # it answers whatever the disk of the log directory does
        self.files = InMemory(self.dir)
        log = self.files.path(self.name + ".log")
        self.server = self.router.popen(
            ["python3", script, log, str(self.port), self.table]
        )

    def configure(self, preference=1):
        """pe1 asks the cache, every second. In one commit it takes the place
        of the cache with this preference, if there is one."""
        path = vrf_xpath(self.vrf, "/frr-bgp:bgp/frr-bgp-rpki:rpki")
        cache = {"host": self.address, "tcp": {"port": self.port}}
        data = {
            "polling-period": 1,
            "retry-interval": 1,
            "cache": [{"preference": preference, **cache}],
        }
        edit_ok(self.pe1, "merge", path, {"frr-bgp-rpki:rpki": data})

    def drop(self, preference):
        "pe1 asks the cache with this preference no more."
        path = "/frr-bgp:bgp/frr-bgp-rpki:rpki/cache[preference='%d']" % preference
        edit_ok(self.pe1, "delete", vrf_xpath(self.vrf, path))

    def remove(self):
        "pe1 has no RPKI in the instance."
        path = vrf_xpath(self.vrf, "/frr-bgp:bgp/frr-bgp-rpki:rpki")
        edit_ok(self.pe1, "remove", path)

    def known(self, *prefixes):
        "Wait until the table of pe1 is this one."
        vrf = "" if self.vrf == "default" else " vrf %s" % self.vrf
        cmd = "show rpki prefix-table%s json" % vrf

        def check():
            got = sorted(e["prefix"] for e in show(self.pe1, cmd).get("prefixes", []))
            want = sorted(prefix.split("/")[0] for prefix in prefixes)
            return None if got == want else got

        wait_for(check, "pe1 has another table than %s" % (prefixes,), 30)

    def unreachable(self):
        "None when pe1 is connected to no cache."
        vrf = "" if self.vrf == "default" else " vrf %s" % self.vrf
        connections = show(self.pe1, "show rpki cache-connection%s json" % vrf)
        states = [entry["state"] for entry in connections.get("connections", [])]
        return states if "connected" in states else None

    def stop(self):
        "End the cache."
        if self.server:
            self.server.kill()
            self.server.wait()
            self.files.keep()


# the route's origin: (router, VRF there), its cache and the instance of the
# neighbor that sends it to pe1
ORIGINS = {
    "vpn": ("pe2", "cust", "pe3", "default", "192.168.0.3"),
    "vrf": ("ce1", "default", "ce1", "red", "10.0.1.2"),
}


@pytest.fixture(params=sorted(ORIGINS))
def origin(request, pe1):
    "A cache with an empty table, not configured, and who sends the route."
    router, vrf, host, instance, address = ORIGINS[request.param]
    gears = pe1.tgen.gears
    cache = Cache(gears[host], pe1, instance, address)
    cache.set()
    cache.serve()
    yield gears[router], vrf, cache
    cache.remove()
    cache.stop()


# another prefix for each test and each origin
def prefix_of(number, cache):
    return "10.%d.%d.0/24" % (number, 0 if cache.vrf == "default" else 1)


def test_rpki_cache_comes_and_goes(pe1, origin):
    """The route is there before the cache is in sync, as after a start. The
    cache makes it invalid. Then the RPKI of the instance is removed."""
    router, vrf, cache = origin
    prefix = prefix_of(21, cache)
    network(router, vrf, prefix)
    try:
        wait_for(lambda: imported(pe1, "t-rpki", prefix), "not invalid without a cache")
        cache.set(prefix)
        cache.configure()
        cache.known(prefix)
        wait_for(
            lambda: absent(pe1, "t-rpki", prefix),
            "import of a route that is invalid since the cache is in sync",
        )
        untouched(pe1, prefix)
        cache.remove()
        wait_for(
            lambda: imported(pe1, "t-rpki", prefix),
            "no import of a route that is not invalid without a cache",
        )
    finally:
        network(router, vrf, prefix, False)


def test_rpki_removed(pe1, origin):
    "The route was refused as invalid when it came, then RPKI is removed."
    router, vrf, cache = origin
    prefix = prefix_of(22, cache)
    cache.set(prefix)
    cache.configure()
    cache.known(prefix)
    network(router, vrf, prefix)
    try:
        untouched(pe1, prefix)
        assert absent(pe1, "t-rpki", prefix) is None, "import of an invalid route"
        cache.remove()
        wait_for(
            lambda: imported(pe1, "t-rpki", prefix),
            "no import of a route that is not invalid without RPKI",
        )
    finally:
        network(router, vrf, prefix, False)


def test_rpki_route_becomes_invalid(pe1, origin):
    "One answer of a running cache changes: the route becomes invalid."
    router, vrf, cache = origin
    prefix = prefix_of(23, cache)
    cache.set("10.99.0.0/24")
    cache.configure()
    cache.known("10.99.0.0/24")
    network(router, vrf, prefix)
    try:
        wait_for(lambda: imported(pe1, "t-rpki", prefix), "no answer for it yet")
        cache.set("10.99.0.0/24", prefix)
        cache.known("10.99.0.0/24", prefix)
        wait_for(
            lambda: absent(pe1, "t-rpki", prefix),
            "import of a route that became invalid",
        )
        untouched(pe1, prefix)
    finally:
        network(router, vrf, prefix, False)


def test_rpki_route_stops_being_invalid(pe1, origin):
    "One answer of a running cache changes: the route is invalid no more."
    router, vrf, cache = origin
    prefix = prefix_of(24, cache)
    cache.set("10.99.0.0/24", prefix)
    cache.configure()
    cache.known("10.99.0.0/24", prefix)
    network(router, vrf, prefix)
    try:
        untouched(pe1, prefix)
        assert absent(pe1, "t-rpki", prefix) is None, "import of an invalid route"
        cache.set("10.99.0.0/24")
        cache.known("10.99.0.0/24")
        wait_for(
            lambda: imported(pe1, "t-rpki", prefix),
            "no import of a route that is invalid no more",
        )
    finally:
        network(router, vrf, prefix, False)


def test_rpki_only_cache_is_replaced(pe1, origin):
    """The old cache knows neither prefix, or one of them: the new one makes
    one route invalid and the other one invalid no more."""
    router, vrf, cache = origin
    gone, back = prefix_of(25, cache), prefix_of(26, cache)
    second = cache.another()
    second.set("10.99.0.0/24", gone)
    second.serve()
    cache.set(back)
    cache.configure()
    cache.known(back)
    try:
        network(router, vrf, gone)
        network(router, vrf, back)
        wait_for(lambda: imported(pe1, "t-rpki", gone), "no answer for it yet")
        untouched(pe1, back)
        assert absent(pe1, "t-rpki", back) is None, "import of an invalid route"
        second.configure()
        second.known("10.99.0.0/24", gone)
        wait_for(
            lambda: absent(pe1, "t-rpki", gone),
            "import of a route that the new cache makes invalid",
        )
        wait_for(
            lambda: imported(pe1, "t-rpki", back),
            "no import of a route the new cache does not know",
        )
        untouched(pe1, gone)
    finally:
        network(router, vrf, gone, False)
        network(router, vrf, back, False)
        second.stop()


def test_rpki_one_of_two_caches_is_removed(pe1, origin):
    """The cache in use makes the route invalid and is removed, the other one
    does not know it: RPKI goes on without a stop."""
    router, vrf, cache = origin
    prefix = prefix_of(27, cache)
    second = cache.another()
    second.set("10.99.0.0/24")
    second.serve()
    cache.set(prefix)
    cache.configure()
    cache.known(prefix)
    second.configure(preference=2)
    try:
        network(router, vrf, prefix)
        untouched(pe1, prefix)
        assert absent(pe1, "t-rpki", prefix) is None, "import of an invalid route"
        cache.drop(1)
        cache.known("10.99.0.0/24")
        wait_for(
            lambda: imported(pe1, "t-rpki", prefix),
            "no import of a route that only the removed cache made invalid",
        )
    finally:
        network(router, vrf, prefix, False)
        second.stop()


def test_rpki_cache_out_of_reach(pe1, origin):
    """The cache is stopped: what it said counts until its time runs out,
    ten minutes at least, so the import stays away."""
    router, vrf, cache = origin
    prefix = prefix_of(28, cache)
    cache.set(prefix)
    cache.configure()
    cache.known(prefix)
    network(router, vrf, prefix)
    try:
        untouched(pe1, prefix)
        cache.stop()
        wait_for(cache.unreachable, "the cache is still connected")
        leak_again(pe1, "t-rpki", "import-from-vpn")
        untouched(pe1, prefix)
        assert absent(pe1, "t-rpki", prefix) is None, "import of an invalid route"
    finally:
        network(router, vrf, prefix, False)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
