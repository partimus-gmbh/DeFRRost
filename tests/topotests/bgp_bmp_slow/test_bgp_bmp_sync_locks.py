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
#   | bmp_slow |/
#   +----------+
#
# bmp_fast reads and logs all it gets. bmp_slow reads a few KB at a time, so
# r1's sync to it takes far longer than the test needs to act in the middle of
# the VPN table.
#
# The routes are r1's own networks. A table sync looks up every prefix it
# walks and holds the RD's node of a two-level table while it walks the RD.
# Every such lock keeps a "BGP node" allocated after its routes are gone. The
# reference is bgpd's count of "BGP node" and "BGP table" (show memory bgpd
# json) after the routes were added and removed with no BMP session at all.
#
# - A session to bmp_fast syncs all routes: bmp_fast logs every one of them.
#   After the routes are removed, the counts are back at the reference.
# - A session to bmp_slow is in the middle of the VPN table. Its sync is
#   restarted by a change of what the target monitors, and the restarted walk
#   is in the middle of the VPN table again, holding the RD, when the session
#   is closed. After the routes are removed, the counts are back at the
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
SLOW_IP = "192.0.2.11"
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
        "bmp_slow", ip=SLOW_IP, defaultRoute="via 192.0.2.1", port=BMP_PORT
    )

    s1 = tgen.add_switch("s1")
    s1.add_link(tgen.gears["r1"])
    s1.add_link(tgen.gears["bmp_fast"])
    s1.add_link(tgen.gears["bmp_slow"])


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

    tgen.gears["bmp_fast"].start(log_file=_fast_log(tgen))
    # about 8 KB a second: the sync of the VPN table takes about a minute
    _start_collector(
        tgen,
        "bmp_slow",
        "{}/collector.py --slow --read-delay 0.5 -l {}".format(
            CWD, os.path.join(tgen.logdir, "bmp_slow", "col.log")
        ),
    )


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.gears["bmp_fast"].stop()
    _stop_collector(tgen, "bmp_slow")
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


def _fast_log(tgen):
    return os.path.join(tgen.logdir, "bmp_fast", "bmp.log")


def _fast_locrib_routes(tgen):
    "{(rd, prefix)} of the Loc-RIB updates bmp_fast logged."
    out = tgen.gears["bmp_fast"].run("cat {} 2>/dev/null".format(_fast_log(tgen)))
    routes = set()
    for line in out.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if (
            m.get("bmp_log_type") == "update"
            and m.get("policy") == "loc-rib"
            and "ip_prefix" in m
        ):
            routes.add((m.get("rd"), m["ip_prefix"]))
    return routes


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


def _monsent(router, ip):
    "MonSent of the session to ip, None while there is none."
    client = _parse_bmp_clients(router).get(ip)
    logger.info("bmp session to %s: %s" % (ip, client))
    return client["monsent"] if client else None


def _wait_monsent(router, ip, low, high, what):
    """Waits until the session to ip has sent more than low and fewer than
    high messages, and returns the count."""

    def check():
        monsent = _monsent(router, ip)
        return monsent is not None and low < monsent < high

    _, ok = topotest.run_and_expect(check, True, count=120, wait=0.5)
    monsent = _monsent(router, ip)
    assert ok, "%s: the session to %s sent %s messages, not between %d and %d" % (
        what,
        ip,
        monsent,
        low,
        high,
    )
    return monsent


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
    want = NUNI + NVPN

    def routes_logged():
        got = len(_fast_locrib_routes(tgen))
        logger.info("bmp_fast logged %d of %d routes" % (got, want))
        return got

    _, got = topotest.run_and_expect(routes_logged, want, count=120, wait=1)
    assert got == want, "bmp_fast got %d routes, r1 has %d" % (got, want)

    _set_routes(r1, False)
    _expect_counts(r1, REFERENCE, "after a full sync")

    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nno bmp targets fast\nexit\nend\n"
    )


def test_cut_sync_keeps_nothing():
    """A session is in the middle of the VPN table, its sync restarts on a
    monitoring change, and the session is closed while the restarted walk is
    in the middle of the VPN table again. After the routes are removed, bgpd
    holds the reference counts: the restart and the close gave back the
    position in the VPN table, the RD's node included, and the walk gave back
    every prefix it looked up."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    _set_routes(r1, True)
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 bmp targets slow
  bmp monitor ipv4 vpn loc-rib
  bmp connect {} port {} min-retry 1000 max-retry 10000
 exit
exit
end
""".format(
            SLOW_IP, BMP_PORT
        )
    )
    # only IPv4 VPN is monitored: past its first message and short of its
    # NVPN routes and End-of-RIB, the walk stands in the RD's table
    monsent = _wait_monsent(r1, SLOW_IP, 1, NVPN - 500, "first walk")
    logger.info("first walk: MonSent %d of %d VPN routes" % (monsent, NVPN))

    # restart the sync of IPv4 VPN while it stands in the RD's table
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nbmp targets slow\n"
        "bmp monitor ipv4 vpn post-policy\nexit\nexit\nend\n"
    )
    restart = _monsent(r1, SLOW_IP)
    assert restart is not None, "the session to %s is gone" % SLOW_IP
    # the restarted walk sends a Loc-RIB and a post-policy message for each
    # route: a message after the restart and fewer than NVPN of them put it
    # in the RD's table, holding the RD's node
    monsent = _wait_monsent(r1, SLOW_IP, restart, restart + NVPN, "restarted walk")
    logger.info("restarted walk: %d messages" % (monsent - restart))

    # close the session
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nbmp targets slow\n"
        "no bmp connect {} port {} min-retry 1000 max-retry 10000\n"
        "exit\nexit\nend\n".format(SLOW_IP, BMP_PORT)
    )

    def closed():
        return SLOW_IP in _parse_bmp_clients(r1)

    _, still_open = topotest.run_and_expect(closed, False, count=30, wait=1)
    assert not still_open, "the session to %s did not close" % SLOW_IP

    _set_routes(r1, False)
    _expect_counts(r1, REFERENCE, "after a sync cut in the VPN table")

    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nno bmp targets slow\nexit\nend\n"
    )


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
