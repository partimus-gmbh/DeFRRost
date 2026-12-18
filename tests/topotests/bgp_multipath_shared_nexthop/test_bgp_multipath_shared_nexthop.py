#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Multipaths of a route that share a next hop, and what zebra and the kernel
get of them.

    r1 (AS 65000) --- s1 --- peer1 10.0.1.101 (AS 65001)
                         --- peer2 10.0.1.102 (AS 65001)
                         --- peer3 10.0.1.103 (AS 65001)

The three ExaBGP peers announce, each over its own session:

- 198.51.100.0/24: peer1 and peer2 with next hop 10.0.1.101 (A), peer3
  with 10.0.1.103 (B), no link bandwidth: three multipaths, two through A.
- 198.51.101.0/24: peer1 and peer2 with next hop A, peer1 with SR-TE color
  1, peer2 with color 2.
- 198.51.102.0/24: as the first, each path with a link bandwidth: 2^63
  bytes per second through A on peer1 and peer2, 1 through B.
- 198.51.103.0/24: as the first, a link bandwidth of 4 bytes per second on
  peer1's path through A and on peer3's through B, none on peer2's.
- 198.51.104.0/24 to 198.51.106.0/24: as the first, each path with a
  next hop characteristic whose next-next hop nodes give it a weight: 4
  next-next hops (weight 4) or none (weight 0, the weight is absent).
  198.51.104.0/24: 4 and 0 through A, 4 through B. 198.51.105.0/24: 0 and
  0 through A, 4 through B. 198.51.106.0/24: 0 on every path.
- 198.51.107.0/24: as the first, each path with a link bandwidth of 2^62
  bytes per second: 2^63 through A against 2^62 through B.

The setting of link bandwidth in best path selection decides which
weights bgpd uses: each value is set at run time in turn, then removed.
"""

import json
import os
import re
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

A = "10.0.1.101"
B = "10.0.1.103"
PLAIN = "198.51.100.0/24"
COLORED = "198.51.101.0/24"
BANDWIDTH = "198.51.102.0/24"
ONE_BANDWIDTH = "198.51.103.0/24"
NNHN_MIXED = "198.51.104.0/24"
NNHN_ABSENT_A = "198.51.105.0/24"
NNHN_ABSENT = "198.51.106.0/24"
LARGE_RATIO = "198.51.107.0/24"
UINT64_MAX = 2**64 - 1
SERVICES = "/frr-services:services"
LINK_BANDWIDTH = (
    SERVICES + "/l3vpn[name='default']/frr-bgp:bgp/best-path/link-bandwidth"
)


def build_topo(tgen):
    "r1 and three ExaBGP peers on one switch."
    r1 = tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    for number in (1, 2, 3):
        peer = tgen.add_exabgp_peer(
            "peer%d" % number, ip="10.0.1.10%d/24" % number, defaultRoute="via 10.0.1.1"
        )
        switch.add_link(peer)


def setup_module(mod):
    "Start r1 with the bgpd debug of what it sends zebra, then the peers."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    r1.vtysh_cmd("debug bgp zebra")

    for number in (1, 2, 3):
        peer = tgen.gears["peer%d" % number]
        peer.start(os.path.join(CWD, peer.name), os.path.join(CWD, "exabgp.env"))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def _multipaths(prefix):
    "The number of multipaths of prefix in bgpd."
    output = (
        get_topogen()
        .gears["r1"]
        .vtysh_cmd("show bgp ipv4 unicast %s json" % prefix, isjson=True)
    )
    return len([path for path in output.get("paths", []) if path.get("multipath")])


def _zebra_nexthops(prefix):
    """zebra's installed BGP route prefix: its active nexthops (address,
    SR-TE color, weight) sorted. None without one."""
    output = (
        get_topogen()
        .gears["r1"]
        .vtysh_cmd("show ip route %s json" % prefix, isjson=True)
    )
    for route in output.get(prefix, []):
        if route.get("protocol") != "bgp" or not route.get("installed"):
            continue
        logger.info("r1: zebra route %s: %s", prefix, route)
        return sorted(
            (
                {
                    "ip": nh.get("ip"),
                    "color": nh.get("srteColor"),
                    "weight": nh.get("weight"),
                }
                for nh in route.get("nexthops", [])
                if nh.get("active")
            ),
            key=lambda nh: (nh["ip"], str(nh["color"])),
        )
    return None


def _kernel_weights(prefix):
    """The kernel's nexthops of prefix: gateway and weight (1 where the
    kernel shows none), sorted. [] without the route."""
    r1 = get_topogen().gears["r1"]
    output = r1.cmd_raises("ip -4 -j route show %s" % prefix)
    routes = json.loads(output) if output.strip() else []
    if not routes:
        return []
    route = routes[0]
    if "nhid" in route:
        group = json.loads(r1.cmd_raises("ip -j nexthop get id %d" % route["nhid"]))[0]
        members = group.get("group", [{"id": route["nhid"]}])
        result = []
        for member in members:
            entry = json.loads(r1.cmd_raises("ip -j nexthop get id %d" % member["id"]))[
                0
            ]
            result.append((entry.get("gateway"), member.get("weight", 1)))
        return sorted(result)
    if "nexthops" in route:
        return sorted(
            (nh.get("gateway"), nh.get("weight", 1)) for nh in route["nexthops"]
        )
    return [(route.get("gateway"), 1)]


def _expect(test_func, expected, what):
    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "r1: %s: %s, expected %s" % (what, result, expected)


def test_converged():
    "bgpd has the three multipaths of the plain route and the bandwidth route."
    _skip_on_failure()
    for prefix, count in (
        (PLAIN, 3),
        (COLORED, 2),
        (BANDWIDTH, 3),
        (ONE_BANDWIDTH, 3),
        (NNHN_MIXED, 3),
        (NNHN_ABSENT_A, 3),
        (NNHN_ABSENT, 3),
        (LARGE_RATIO, 3),
    ):
        _expect(partial(_multipaths, prefix), count, "multipaths of %s" % prefix)


def test_shared_next_hop_counts_once():
    """Three multipaths, two through A, without a weight: zebra and the
    kernel get A and B once each, with the same weight, as zebra made of
    the second path through A before (a duplicate next hop)."""
    _skip_on_failure()
    _expect(
        partial(_zebra_nexthops, PLAIN),
        [
            {"ip": A, "color": None, "weight": 1},
            {"ip": B, "color": None, "weight": 1},
        ],
        "zebra nexthops of %s" % PLAIN,
    )
    _expect(partial(_kernel_weights, PLAIN), [(A, 1), (B, 1)], "kernel %s" % PLAIN)


def test_colors_of_the_paths():
    """Two multipaths through A with SR-TE colors 1 and 2: zebra gets two
    nexthops, each with the color of its own path."""
    _skip_on_failure()
    _expect(
        partial(_zebra_nexthops, COLORED),
        [
            {"ip": A, "color": 1, "weight": 1},
            {"ip": A, "color": 2, "weight": 1},
        ],
        "zebra nexthops of %s" % COLORED,
    )


def _sent_weights(prefix):
    """The weights of the nexthops of the last announcement of prefix that
    bgpd's debug logged, by next hop."""
    r1 = get_topogen().gears["r1"]
    log = r1.cmd("cat %s/bgpd.log" % r1.gearlogdir)
    weights = None
    lines = log.splitlines()
    for index, line in enumerate(lines):
        if "Tx route add" not in line or prefix not in line:
            continue
        weights = {}
        for follow in lines[index + 1 :]:
            match = re.search(r"nhop \[\d+\]: (\S+) .* wt (\d+)", follow)
            if not match:
                break
            weights[match.group(1)] = int(match.group(2))
    return weights


def test_bandwidth_sum_saturates():
    """The two paths through A have 2^63 bytes per second each: the sum
    that A carries to zebra is the largest weight there is, not a wrapped
    zero, and B keeps its own."""
    _skip_on_failure()
    _expect(
        partial(_sent_weights, BANDWIDTH),
        {A: UINT64_MAX, B: 1},
        "weights sent to zebra for %s" % BANDWIDTH,
    )


def test_large_weights_keep_their_ratio():
    """zebra scales weights near 2^64 to the kernel's range by their
    ratio: the saturated sum through A against 1 through B is the largest
    kernel weight against the smallest, 2^63 against 2^62 is 2:1."""
    _skip_on_failure()
    _expect_weights(BANDWIDTH, {A: UINT64_MAX, B: 1}, [(A, 255), (B, 1)])
    _expect_weights(LARGE_RATIO, {A: 2**63, B: 2**62}, [(A, 255), (B, 127)])


def _set_link_bandwidth(value):
    "Set best-path link-bandwidth to value, remove it where None."
    if value is None:
        edit = ("remove", LINK_BANDWIDTH, None)
    else:
        bgp = {"best-path": {"link-bandwidth": value}}
        edit = (
            "merge",
            SERVICES,
            {
                "frr-services:services": {
                    "l3vpn": [{"name": "default", "frr-bgp:bgp": bgp}]
                }
            },
        )
    edits_ok(get_topogen().gears["r1"], [edit])


def _expect_weights(prefix, sent, kernel):
    """bgpd sends zebra the weights sent for prefix by next hop, and the
    kernel installs the weights kernel."""
    _expect(partial(_sent_weights, prefix), sent, "weights sent for %s" % prefix)
    _expect(partial(_kernel_weights, prefix), kernel, "kernel %s" % prefix)


def test_one_bandwidth_unset():
    """A link bandwidth on one path through A and on the path through B,
    none on the other path through A, link-bandwidth unset: not every path
    has one, so no weight goes to zebra and A and B count once each."""
    _skip_on_failure()
    _expect_weights(ONE_BANDWIDTH, {A: 0, B: 0}, [(A, 1), (B, 1)])


def test_one_bandwidth_skip_missing():
    """skip-missing: the path through A without a link bandwidth is left
    out, A and B have 4 each."""
    _skip_on_failure()
    _set_link_bandwidth("skip-missing")
    _expect_weights(ONE_BANDWIDTH, {A: 4, B: 4}, [(A, 255), (B, 255)])


def test_one_bandwidth_default_weight_for_missing():
    """default-weight-for-missing: the path through A without a link
    bandwidth has weight 1, so A has 4 + 1 against 4 of B."""
    _skip_on_failure()
    _set_link_bandwidth("default-weight-for-missing")
    _expect_weights(ONE_BANDWIDTH, {A: 5, B: 4}, [(A, 255), (B, 204)])


def test_next_next_hop_weights():
    """ignore: the link bandwidth is no weight, the best path has a next
    hop characteristic, so the next-next hop nodes give the weights. An
    absent weight (0) next to a weight of the same next hop counts as the
    receiver takes it, as 1: 4 + 0 through A is 5. A next hop whose paths
    all lack a weight has none, as one path without a weight: 0 + 0
    through A against 4 of B is A without a weight, which the kernel gets
    as its smallest, and on every path A and B count once each. The route
    with one bandwidth path has no next hop characteristic and no
    weight."""
    _skip_on_failure()
    _set_link_bandwidth("ignore")
    _expect_weights(NNHN_MIXED, {A: 5, B: 4}, [(A, 255), (B, 204)])
    _expect_weights(NNHN_ABSENT_A, {A: 0, B: 4}, [(A, 1), (B, 255)])
    _expect_weights(NNHN_ABSENT, {A: 0, B: 0}, [(A, 1), (B, 1)])
    _expect_weights(ONE_BANDWIDTH, {A: 0, B: 0}, [(A, 1), (B, 1)])


def test_link_bandwidth_removed():
    """link-bandwidth removed again: the next-next hop nodes give no weight,
    and the route with one bandwidth path is back to A and B once each."""
    _skip_on_failure()
    _set_link_bandwidth(None)
    _expect_weights(NNHN_MIXED, {A: 0, B: 0}, [(A, 1), (B, 1)])
    _expect_weights(ONE_BANDWIDTH, {A: 0, B: 0}, [(A, 1), (B, 1)])


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
