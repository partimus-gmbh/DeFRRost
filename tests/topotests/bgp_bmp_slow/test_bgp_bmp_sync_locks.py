#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# What a BMP session's table sync keeps of bgpd's tables once the sync is
# over, finished or cut short: nothing.
#
#   +----------+
#   | bmp_fast |\
#   +----------+ \        +------+
#                  s1 --- |  R1  |  (-M bmp; NUNI IPv4 unicast networks and
#   +----------+ /        +------+   NVPN IPv4 VPN networks under RD 7:7)
#   | bmp_hold |/
#   +----------+
#
# bmp_fast reads all it gets. bmp_hold accepts the session and never reads,
# so r1's sync to it stops in the middle of the VPN table and stays there.
#
# The routes are r1's own networks. A table sync looks up every prefix it
# walks and holds the RD's node of a two-level table while it walks the RD.
# Every such lock keeps a "BGP node" allocated after its routes are gone. The
# reference is bgpd's count of "BGP node" and "BGP table" (show memory bgpd
# json) after the routes were added and removed with no BMP session at all.
#
# - A session to bmp_fast syncs all routes. After the routes are removed, the
#   counts are back at the reference.
# - A session to bmp_hold stops in the middle of the VPN table. Its sync is
#   restarted by a change of what the target monitors, then the session is
#   closed. After the routes are removed, the counts are back at the
#   reference.

import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../lib/"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

FAST_IP = "192.0.2.10"
HOLD_IP = "192.0.2.11"
BMP_PORT = 1789
RD = "7:7"
NUNI = 500
NVPN = 4000

# the memory counts with no BMP session, set by the first test
REFERENCE = {}


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_bmp_server(
        "bmp_fast", ip=FAST_IP, defaultRoute="via 192.0.2.1", port=BMP_PORT
    )
    tgen.add_bmp_server(
        "bmp_hold", ip=HOLD_IP, defaultRoute="via 192.0.2.1", port=BMP_PORT
    )

    s1 = tgen.add_switch("s1")
    s1.add_link(tgen.gears["r1"])
    s1.add_link(tgen.gears["bmp_fast"])
    s1.add_link(tgen.gears["bmp_hold"])


def _start_collector(tgen, name, command):
    node = tgen.gears[name]
    logdir = os.path.join(tgen.logdir, name)
    node.run("chmod 777 {}".format(logdir))
    pidf = os.path.join(logdir, "col.pid")
    node.run(
        "python3 {} -a {} -p {} -r {} &".format(command, node.ip, BMP_PORT, pidf),
        stdout=None,
    )
    node.pid_file = pidf


def _stop_collector(tgen, name):
    node = tgen.gears[name]
    pidf = getattr(node, "pid_file", None)
    if pidf and os.path.exists(pidf):
        node.run("kill $(cat {}) 2>/dev/null".format(pidf))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "sync_locks/r1/frr.conf"),
        [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
    )
    tgen.start_router()

    _start_collector(
        tgen,
        "bmp_fast",
        "{}/collector.py -l {}".format(
            CWD, os.path.join(tgen.logdir, "bmp_fast", "col.log")
        ),
    )
    _start_collector(tgen, "bmp_hold", "{}/hold_collector.py".format(CWD))


def teardown_module(_mod):
    tgen = get_topogen()
    _stop_collector(tgen, "bmp_fast")
    _stop_collector(tgen, "bmp_hold")
    tgen.stop_topology()


def _vtysh_json(router, command):
    try:
        return json.loads(router.vtysh_cmd(command))
    except ValueError:
        return {}


def _memory_count(router, name):
    """currentAllocations of memory type name in bgpd. vtysh answers
    {"bgpd": {"bgpd": [...], "libfrr": [...]}}."""
    groups = _vtysh_json(router, "show memory bgpd json").get("bgpd", {})
    for memtype in groups.get("bgpd", []) if isinstance(groups, dict) else []:
        if memtype.get("name") == name:
            return memtype.get("currentAllocations")
    return None


def _counts(router):
    return {
        "BGP node": _memory_count(router, "BGP node"),
        "BGP table": _memory_count(router, "BGP table"),
    }


def _route_counts(router):
    uni = _vtysh_json(router, "show bgp ipv4 unicast json").get("routes", {})
    vpn = _vtysh_json(router, "show bgp ipv4 vpn json").get("routes", {})
    rds = vpn.get("routeDistinguishers", {}) if isinstance(vpn, dict) else {}
    return {"unicast": len(uni), "vpn": len(rds.get(RD, {}))}


def _networks(remove):
    no = "no " if remove else ""
    lines = ["configure terminal", "router bgp 65001", " address-family ipv4 unicast"]
    for i in range(NUNI):
        lines.append("  {}network 172.20.{}.{}/32".format(no, i // 256, i % 256))
    lines += [" exit-address-family", " address-family ipv4 vpn"]
    for i in range(NVPN):
        lines.append(
            "  {}network 10.{}.{}.0/24 rd {} label 100".format(
                no, i // 256, i % 256, RD
            )
        )
    lines += [" exit-address-family", "exit", "end"]
    return "\n".join(lines) + "\n"


def _set_routes(router, present):
    router.vtysh_cmd(_networks(not present))
    want = {"unicast": NUNI, "vpn": NVPN} if present else {"unicast": 0, "vpn": 0}

    def check():
        got = _route_counts(router)
        logger.info("r1 routes: %s" % got)
        return got

    _, result = topotest.run_and_expect(check, want, count=120, wait=1)
    assert result == want, "r1 routes are %s, not %s" % (result, want)


def _settled_counts(router):
    "The memory counts once they stay the same for three reads in a row."
    seen = []

    def check():
        seen.append(_counts(router))
        logger.info("r1 memory counts: %s" % seen[-1])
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


def _parse_bmp_clients(router):
    """`show bmp` connected-client lines -> {ip: {monsent, byteq, byteqkernel}}."""
    out = router.vtysh_cmd("show bmp")
    res = {}
    for line in out.splitlines():
        f = line.split()
        # "<ip>:<port> <uptime> <MonSent> <MirrSent> <MirrLost> <ByteSent> <ByteQ> <ByteQKernel>"
        if len(f) >= 8 and ":" in f[0] and re.match(r"^\d+:\d+", f[1]):
            ip = f[0].rsplit(":", 1)[0]
            try:
                res[ip] = {
                    "monsent": int(f[2]),
                    "byteq": int(f[6]),
                    "byteqkernel": int(f[7]),
                }
            except ValueError:
                continue
    return res


def _wait_session(router, ip, done, what):
    """Waits until the session to ip answers done(client) True for three reads
    in a row with the same MonSent."""
    seen = []

    def check():
        client = _parse_bmp_clients(router).get(ip)
        logger.info("bmp session to %s: %s" % (ip, client))
        if client is None or not done(client):
            seen.clear()
            return False
        seen.append(client["monsent"])
        return len(seen) >= 3 and seen[-1] == seen[-2] == seen[-3]

    _, ok = topotest.run_and_expect(check, True, count=120, wait=1)
    assert ok, "%s: session to %s is %s" % (
        what,
        ip,
        _parse_bmp_clients(router).get(ip),
    )
    return seen[-1]


def test_reference_without_bmp():
    "The counts after the routes were added and removed, with no BMP session."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    _set_routes(r1, True)
    _set_routes(r1, False)
    REFERENCE.update(_settled_counts(r1))
    logger.info("reference memory counts: %s" % REFERENCE)


def test_full_sync_keeps_nothing():
    """A session syncs every route. After the routes are removed, bgpd holds
    the reference counts: the sync gave back every prefix it looked up."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    _set_routes(r1, True)
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 bmp targets fast
  bmp monitor ipv4 unicast loc-rib
  bmp monitor ipv4 vpn loc-rib
  bmp connect {} port {} min-retry 1000 max-retry 10000
 exit
exit
end
""".format(
            FAST_IP, BMP_PORT
        )
    )
    monsent = _wait_session(
        r1,
        FAST_IP,
        lambda c: c["monsent"] >= NUNI + NVPN and c["byteq"] == 0,
        "full sync",
    )
    logger.info("full sync: MonSent %d" % monsent)

    _set_routes(r1, False)
    _expect_counts(r1, REFERENCE, "after a full sync")

    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nno bmp targets fast\nexit\nend\n"
    )


def test_cut_sync_keeps_nothing():
    """A session stops in the middle of the VPN table, its sync restarts on a
    monitoring change and the session is closed. After the routes are removed,
    bgpd holds the reference counts: the restart and the close gave back the
    position in the VPN table, and the walk gave back every prefix it looked
    up."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    _set_routes(r1, True)
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 bmp targets hold
  bmp monitor ipv4 vpn loc-rib
  bmp connect {} port {} min-retry 1000 max-retry 10000
 exit
exit
end
""".format(
            HOLD_IP, BMP_PORT
        )
    )
    monsent = _wait_session(
        r1,
        HOLD_IP,
        lambda c: c["monsent"] > 1 and (c["byteq"] > 0 or c["byteqkernel"] > 0),
        "sync held by the collector",
    )
    logger.info("held sync: MonSent %d of %d VPN routes" % (monsent, NVPN))
    assert monsent < NVPN, (
        "the collector did not hold the sync in the VPN table: %d messages "
        "sent for %d routes" % (monsent, NVPN)
    )

    # restart the sync of IPv4 VPN while it stands in the RD's table
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nbmp targets hold\n"
        "bmp monitor ipv4 vpn post-policy\nexit\nexit\nend\n"
    )
    # close the session
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nbmp targets hold\n"
        "no bmp connect {} port {} min-retry 1000 max-retry 10000\n"
        "exit\nexit\nend\n".format(HOLD_IP, BMP_PORT)
    )

    def closed():
        return HOLD_IP in _parse_bmp_clients(r1)

    _, still_open = topotest.run_and_expect(closed, False, count=30, wait=1)
    assert not still_open, "the session to %s did not close" % HOLD_IP

    _set_routes(r1, False)
    _expect_counts(r1, REFERENCE, "after a sync cut in the VPN table")

    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nno bmp targets hold\nexit\nend\n"
    )


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
