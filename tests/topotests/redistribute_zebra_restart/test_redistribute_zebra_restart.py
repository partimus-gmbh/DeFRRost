#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What ospfd, ospf6d and isisd redistribute, over a restart of zebra.

zebra tells a daemon only about the routes it asked for, and a zebra that starts
again knows no request. The configuration of the daemons is not entered again
here, they have to ask on their own. r1 redistributes, r2 observes.

          eth0 --- s1 --- eth0
    r1                          r2
          eth1 --- s2 --- eth1
               VRF blue
"""

import pytest
from lib import topotest
from lib.topogen import Topogen
from lib.topotest import expect_within

pytestmark = [
    pytest.mark.ospfd,
    pytest.mark.ospf6d,
    pytest.mark.isisd,
    pytest.mark.mgmtd,
]

LIMIT = 40
BLUE_TABLE = 1001
IMPORTED_TABLE = 20

IPV4 = "198.51.100.0/24"
IPV6 = "2001:db8:51::/64"
FROM_TABLE = "203.0.113.0/24"
STAYS = {"ipv4": "192.0.2.0/24", "ipv6": "2001:db8:52::/64"}
DEFAULT = {"ipv4": "0.0.0.0/0", "ipv6": "::/0"}

# the protocol on r2, the prefix, its VRF, the table of r1 it goes into
CASES = []
for _vrf, _table in ((None, None), ("blue", BLUE_TABLE)):
    for _proto, _prefix in (
        ("ospf", IPV4),
        ("ospf", DEFAULT["ipv4"]),
        ("ospf6", IPV6),
        ("ospf6", DEFAULT["ipv6"]),
        ("isis", IPV4),
        ("isis", DEFAULT["ipv4"]),
        ("isis", IPV6),
        ("isis", DEFAULT["ipv6"]),
    ):
        CASES.append((_proto, _prefix, _vrf, _table))
CASES.append(("ospf", FROM_TABLE, None, IMPORTED_TABLE))
CASES.append(("isis", FROM_TABLE, None, IMPORTED_TABLE))

each_case = pytest.mark.parametrize(
    "proto,prefix,vrf,table",
    CASES,
    ids=[
        "%s-%s-%s" % (case[0], case[1].split("/")[0], case[2] or case[3] or "main")
        for case in CASES
    ],
)


def family(prefix):
    return "ipv6" if ":" in prefix else "ipv4"


def kernel_route(router, action, prefix, table):
    router.cmd_raises(
        "ip %s route %s blackhole %s%s"
        % (
            "-6" if family(prefix) == "ipv6" else "-4",
            action,
            prefix,
            " table %d" % table if table else "",
        )
    )


def has(router, proto, prefix, vrf):
    "Whether proto brought router a route to prefix, be it the best one or not."
    out = router.vtysh_cmd(
        "show %s route %s%s json"
        % (
            "ipv6" if family(prefix) == "ipv6" else "ip",
            "vrf %s " % vrf if vrf else "",
            prefix,
        ),
        isjson=True,
    )
    return any(entry["protocol"] == proto for entry in out.get(prefix, []))


def wait_has(router, proto, prefix, vrf, wanted):
    expect_within(
        lambda: has(router, proto, prefix, vrf),
        wanted,
        LIMIT,
        desc="%s of %s in %s" % (prefix, proto, vrf or "default"),
    )


def comes_and_goes(r1, r2, case):
    proto, prefix, vrf, table = case
    wait_has(r2, proto, prefix, vrf, False)
    kernel_route(r1, "add", prefix, table)
    try:
        wait_has(r2, proto, prefix, vrf, True)
    finally:
        kernel_route(r1, "del", prefix, table)
    wait_has(r2, proto, prefix, vrf, False)


def staying():
    for proto, af in (
        ("ospf", "ipv4"),
        ("ospf6", "ipv6"),
        ("isis", "ipv4"),
        ("isis", "ipv6"),
    ):
        for vrf in (None, "blue"):
            yield proto, STAYS[af], vrf


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.cmd_raises("ip link add blue type vrf table %d" % BLUE_TABLE)
        router.cmd_raises("ip link set blue up")
        router.cmd_raises("ip link set %s-eth1 master blue" % name)
        router.load_frr_config()
    for prefix in STAYS.values():
        kernel_route(tgen.gears["r1"], "add", prefix, None)
        kernel_route(tgen.gears["r1"], "add", prefix, BLUE_TABLE)
    tgen.start_router()
    for proto, prefix, vrf in staying():
        wait_has(tgen.gears["r2"], proto, prefix, vrf, True)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module", name="restarted")
def fixture_restarted(tgen):
    "zebra of r1 is another one, nothing entered the configuration again."
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", error
    return tgen


@each_case
def test_first_zebra(tgen, proto, prefix, vrf, table):
    comes_and_goes(tgen.gears["r1"], tgen.gears["r2"], (proto, prefix, vrf, table))


@each_case
def test_next_zebra(restarted, proto, prefix, vrf, table):
    comes_and_goes(
        restarted.gears["r1"], restarted.gears["r2"], (proto, prefix, vrf, table)
    )


def test_routes_from_before(restarted):
    "What was there before is announced, and goes when it goes."
    r1, r2 = restarted.gears["r1"], restarted.gears["r2"]
    for proto, prefix, vrf in staying():
        wait_has(r2, proto, prefix, vrf, True)
    for prefix in STAYS.values():
        kernel_route(r1, "del", prefix, None)
        kernel_route(r1, "del", prefix, BLUE_TABLE)
    for proto, prefix, vrf in staying():
        wait_has(r2, proto, prefix, vrf, False)


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
