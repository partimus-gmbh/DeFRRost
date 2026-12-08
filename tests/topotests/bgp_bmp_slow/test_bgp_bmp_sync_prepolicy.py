#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# A BMP table sync of pre-policy monitoring through RDs that have nothing
# for it.
#
#   +------+         +------+         +------+
#   | bmp1 | --s1--- |  R1  | --s1--- |  R2  |
#   +------+         +------+         +------+
#
# R1 (-M bmp) has IPv4 VPN networks of its own under the RDs 7:1 to 7:8. R2
# sends R1 an IPv4 VPN route under RD 7:9, which comes after them. Pre-policy
# monitoring sends what neighbors sent: the walk of R1's VPN table crosses
# eight RDs without a message before it gets to R2's route.
#
# - The reference is bgpd's count of "BGP node" and "BGP table" (show memory
#   bgpd json) after the routes were added and removed with no BMP session.
# - A session with IPv4 VPN pre-policy monitoring starts when the routes are
#   there and nothing else happens: R2's route and the End-of-RIB reach the
#   collector. After the routes are removed, the counts are back at the
#   reference: the walk holds no RD.

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../lib/"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

from lib.mgmt_edit import config_loads_ok
from .slowmodel import (
    BGPD_MODEL,
    connect,
    station_group_merge,
    station_group_remove,
    vpn_networks,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BMP_IP = "192.0.2.10"
BMP_PORT = 1789
R2_IP = "192.0.2.2"
LOCAL_RDS = ["7:{}".format(i) for i in range(1, 9)]
NLOCAL = 3
R2_RD = "7:9"
R2_PREFIX = "10.200.0.0/24"
IANA_AFI_IPV4 = 1
IANA_SAFI_MPLS_VPN = 128

# the memory counts with no BMP session, set by the first test
REFERENCE = {}


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_bmp_server("bmp1", ip=BMP_IP, defaultRoute="via 192.0.2.1", port=BMP_PORT)

    s1 = tgen.add_switch("s1")
    s1.add_link(tgen.gears["r1"])
    s1.add_link(tgen.gears["r2"])
    s1.add_link(tgen.gears["bmp1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for name, args in (("r1", BGPD_MODEL), ("r2", None)):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "sync_prepolicy/{}/frr.conf".format(name)),
            [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, args)],
        )
    tgen.start_router()
    config_loads_ok(tgen.gears["r1"])

    tgen.gears["bmp1"].start(log_file=_log_file(tgen))


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.gears["bmp1"].stop()
    tgen.stop_topology()


def _log_file(tgen):
    return os.path.join(tgen.logdir, "bmp1", "bmp.log")


def _messages(tgen):
    "What bmp1 logged."
    out = tgen.gears["bmp1"].run("cat {} 2>/dev/null".format(_log_file(tgen)))
    msgs = []
    for line in out.splitlines():
        try:
            msgs.append(json.loads(line))
        except ValueError:
            continue
    return msgs


def _vtysh_json(router, command):
    try:
        return json.loads(router.vtysh_cmd(command))
    except ValueError:
        return {}


def _configure(router, lines):
    router.vtysh_cmd("\n".join(["configure terminal"] + lines + ["end"]) + "\n")


def _memory_count(router, name):
    """currentAllocations of memory type name in bgpd. vtysh answers
    {"bgpd": {"bgpd": [...], "libfrr": [...]}}."""
    groups = _vtysh_json(router, "show memory bgpd json").get("bgpd", {})
    for memtype in groups.get("bgpd", []) if isinstance(groups, dict) else []:
        if memtype.get("name") == name:
            return memtype.get("currentAllocations")
    return None


def _counts(router):
    """{name: currentAllocations} of "BGP node" and "BGP table", None unless
    bgpd answers both: a read that failed never equals another one."""
    counts = {
        "BGP node": _memory_count(router, "BGP node"),
        "BGP table": _memory_count(router, "BGP table"),
    }
    if not all(isinstance(v, int) for v in counts.values()):
        logger.info("r1 memory counts incomplete: %s" % counts)
        return None
    return counts


def _settled_counts(router):
    "The memory counts once they stay the same for three reads in a row."
    seen = []

    def check():
        counts = _counts(router)
        logger.info("r1 memory counts: %s" % counts)
        if counts is None:
            seen.clear()
            return False
        seen.append(counts)
        return len(seen) >= 3 and seen[-1] == seen[-2] == seen[-3]

    _, ok = topotest.run_and_expect(check, True, count=60, wait=1)
    assert ok, "bgpd's memory counts do not settle: %s" % seen[-3:]
    return seen[-1]


def _expect_counts(router, want, what):
    def check():
        got = _counts(router)
        logger.info("r1 memory counts: %s, reference %s" % (got, want))
        return got

    _, result = topotest.run_and_expect(check, want, count=60, wait=1)
    assert result == want, "%s: bgpd holds %s, the reference is %s" % (
        what,
        result,
        want,
    )


def _local_prefix(rd_index, i):
    return "10.{}.{}.0/24".format(rd_index + 1, i)


def _vpn_networks(asn, networks, present):
    no = "" if present else "no "
    return (
        ["router bgp {}".format(asn), " address-family ipv4 vpn"]
        + [
            "  {}network {} rd {} label 100".format(no, prefix, rd)
            for rd, prefix in networks
        ]
        + [" exit-address-family", "exit"]
    )


def _local_networks():
    return [
        (rd, _local_prefix(n, i))
        for n, rd in enumerate(LOCAL_RDS)
        for i in range(NLOCAL)
    ]


def _vpn_rd_counts(router):
    """{rd: number of routes} of r1's IPv4 VPN table, None when bgpd does
    not answer with its RDs: a failed show is no empty RD. bgpd answers {}
    when it has no RD's table at all."""
    try:
        out = json.loads(router.vtysh_cmd("show bgp ipv4 vpn json"))
    except ValueError:
        return None
    if out == {}:
        return {}
    routes = out.get("routes") if isinstance(out, dict) else None
    rds = routes.get("routeDistinguishers") if isinstance(routes, dict) else None
    if not isinstance(rds, dict):
        return None
    return {rd: len(prefixes) for rd, prefixes in rds.items()}


def _set_routes(tgen, present):
    """Adds or removes r1's networks and the route r2 sends, and waits until
    r1's VPN table has them all or has no RD left."""
    r1 = tgen.gears["r1"]
    vpn_networks(r1, _local_networks(), present)
    _configure(tgen.gears["r2"], _vpn_networks(65002, [(R2_RD, R2_PREFIX)], present))

    want = {}
    if present:
        want = {rd: NLOCAL for rd in LOCAL_RDS}
        want[R2_RD] = 1

    def check():
        got = _vpn_rd_counts(r1)
        logger.info("r1 VPN routes per RD: %s" % got)
        return got

    _, got = topotest.run_and_expect(check, want, count=120, wait=1)
    assert got == want, "r1's VPN routes per RD are %s, not %s" % (got, want)


def test_neighbor_up():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def state():
        peers = _vtysh_json(r1, "show bgp ipv4 vpn summary json").get("peers", {})
        return peers.get(R2_IP, {}).get("state")

    _, got = topotest.run_and_expect(state, "Established", count=60, wait=1)
    assert got == "Established", "r1's neighbor r2 is %s" % got


def test_reference_without_bmp():
    "The counts after the routes were added and removed, with no BMP session."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _set_routes(tgen, True)
    _set_routes(tgen, False)
    REFERENCE.update(_settled_counts(tgen.gears["r1"]))
    logger.info("reference memory counts: %s" % REFERENCE)


def test_prepolicy_walk_crosses_rds():
    """The pre-policy sync crosses the RDs of r1's own networks, which have
    nothing for it, to r2's route under the RD after them. The route and the
    End-of-RIB reach bmp1 with nothing else going on. After the routes are
    removed, bgpd holds the reference counts."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    _set_routes(tgen, True)
    station_group_merge(
        r1,
        "t",
        {
            "monitor": [{"address-family": "ipv4-vpn", "adj-rib-in-pre-policy": True}],
            "connect": [connect(BMP_IP, BMP_PORT, 1000, 10000)],
        },
    )

    def received():
        "The seq of r2's route and of the End-of-RIB after it, where bmp1 has them."
        route = eor = None
        for m in sorted(_messages(tgen), key=lambda m: m.get("seq", -1)):
            if m.get("policy") != "pre-policy" or m.get("peer_ip") != R2_IP:
                continue
            if (
                route is None
                and m.get("bmp_log_type") == "update"
                and m.get("rd") == R2_RD
                and m.get("ip_prefix") == R2_PREFIX
            ):
                route = m.get("seq")
            if (
                route is not None
                and eor is None
                and m.get("bmp_log_type") == "withdraw"
                and m.get("afi") == IANA_AFI_IPV4
                and m.get("safi") == IANA_SAFI_MPLS_VPN
                and "ip_prefix" not in m
            ):
                eor = m.get("seq")
        return {
            "route": route is not None,
            "end-of-rib after the route": eor is not None,
        }

    want = {"route": True, "end-of-rib after the route": True}
    _, got = topotest.run_and_expect(received, want, count=60, wait=1)
    assert (
        got == want
    ), "bmp1 did not get r2's route under %s and then the End-of-RIB: %s" % (
        R2_RD,
        got,
    )

    _set_routes(tgen, False)
    _expect_counts(r1, REFERENCE, "after a pre-policy sync over RDs")

    station_group_remove(r1, "t")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
