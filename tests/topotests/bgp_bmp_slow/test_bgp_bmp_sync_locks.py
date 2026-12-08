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
#   | bmp_slow |/|
#   +----------+ |
#   +----------+ |
#   | bmp_held |/
#   +----------+
#
# bmp_fast reads and logs all it gets. bmp_slow reads a few KB at a time, so
# r1's sync to it takes far longer than the test needs to act in the middle of
# the VPN table. bmp_held reads and logs all it gets, has a small receive
# buffer, and the test stops and continues its process (hold/release), so that
# r1's sync stops in the middle of the VPN table and stays there.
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
# - A session to bmp_held stands in RD 7:7's table, held there, when all of
#   that RD's routes are removed. The emptied table cannot go while the walk
#   holds the RD's node. The collector is released and the walk goes on to
#   RD 7:8. After 7:8's routes are removed too, the counts are back at the
#   reference: the walk gave the emptied RD's node back so that its table
#   went.

import json
import os
import re
import signal
import sys
from collections import Counter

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
HELD_IP = "192.0.2.12"
BMP_PORT = 1789
RD = "7:7"
NUNI = 500
NVPN = 4000
RD_NEXT = "7:8"
NNEXT = 20
RCVBUF = 4096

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
    tgen.add_bmp_server(
        "bmp_held", ip=HELD_IP, defaultRoute="via 192.0.2.1", port=BMP_PORT
    )

    s1 = tgen.add_switch("s1")
    s1.add_link(tgen.gears["r1"])
    s1.add_link(tgen.gears["bmp_fast"])
    s1.add_link(tgen.gears["bmp_slow"])
    s1.add_link(tgen.gears["bmp_held"])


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


def _signal_collector(tgen, name, sig):
    "Sends sig to the collector.py process of name."
    node = tgen.gears[name]
    return node.signal_pidfile(node.pid_file, "collector.py", sig)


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
    tgen.gears["bmp_held"].start(log_file=_held_log(tgen), rcvbuf=RCVBUF)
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
    tgen.gears["bmp_held"].stop()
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


def _uni_prefix(i):
    return "172.20.{}.{}/32".format(i // 256, i % 256)


def _fast_locrib_updates(tgen):
    "Counter {(rd, prefix): times} of the Loc-RIB updates bmp_fast logged."
    return _locrib_updates(tgen, "bmp_fast", _fast_log(tgen))


def _held_log(tgen):
    return os.path.join(tgen.logdir, "bmp_held", "bmp.log")


def _logged(tgen, name, log_file):
    "The messages the library collector name logged."
    out = tgen.gears[name].run("cat {} 2>/dev/null".format(log_file))
    msgs = []
    for line in out.splitlines():
        try:
            msgs.append(json.loads(line))
        except ValueError:
            continue
    return msgs


def _locrib_updates(tgen, name, log_file, after=-1):
    "Counter {(rd, prefix): times} of the Loc-RIB updates name logged after seq after."
    return Counter(
        (m.get("rd"), m["ip_prefix"])
        for m in _logged(tgen, name, log_file)
        if m.get("seq", -1) > after
        and m.get("bmp_log_type") == "update"
        and m.get("policy") == "loc-rib"
        and "ip_prefix" in m
    )


def _locrib_routes(tgen, name, log_file, after=-1):
    "{(rd, prefix)} of the Loc-RIB updates name logged after seq after."
    return set(_locrib_updates(tgen, name, log_file, after))


def _vpn_prefix(rd, i):
    if rd == RD:
        return "10.{}.{}.0/24".format(i // 256, i % 256)
    return "10.100.{}.0/24".format(i)


def _set_vpn_routes(router, rd, count, present):
    """Adds or removes the count VPN networks under rd, and nothing else."""
    no = "" if present else "no "
    lines = ["configure terminal", "router bgp 65001", " address-family ipv4 vpn"]
    for i in range(count):
        lines.append(
            "  {}network {} rd {} label 100".format(no, _vpn_prefix(rd, i), rd)
        )
    lines += [" exit-address-family", "exit", "end"]
    router.vtysh_cmd("\n".join(lines) + "\n")


def _vpn_rd_counts(router):
    """{rd: number of routes} of r1's IPv4 VPN table, None when bgpd does
    not answer with its RDs: a failed show is no empty RD. An RD is listed
    while its table is there, with no route too. bgpd answers {} when it has
    no RD's table at all."""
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


def _expect_vpn_rd_counts(router, want, what):
    def check():
        got = _vpn_rd_counts(router)
        logger.info("r1 VPN routes per RD: %s" % got)
        return got

    _, got = topotest.run_and_expect(check, want, count=120, wait=1)
    assert got == want, "%s: r1's VPN routes per RD are %s, not %s" % (
        what,
        got,
        want,
    )


def _route_counts(router):
    """{"unicast": routes of r1's IPv4 unicast table, "vpn": its IPv4 VPN
    routes under RD}; None where bgpd did not answer with both tables: a
    failed show is no empty table. bgpd answers {} for a VPN table without
    any RD's table."""
    try:
        uni = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
        vpn = json.loads(router.vtysh_cmd("show bgp ipv4 vpn json"))
    except ValueError:
        return None
    routes = uni.get("routes") if isinstance(uni, dict) else None
    if not isinstance(routes, dict):
        return None
    if vpn == {}:
        rds = {}
    else:
        vpn_routes = vpn.get("routes") if isinstance(vpn, dict) else None
        rds = (
            vpn_routes.get("routeDistinguishers")
            if isinstance(vpn_routes, dict)
            else None
        )
        if not isinstance(rds, dict):
            return None
    prefixes = rds.get(RD, {})
    if not isinstance(prefixes, dict):
        return None
    return {"unicast": len(routes), "vpn": len(prefixes)}


def _networks(remove):
    no = "no " if remove else ""
    lines = ["configure terminal", "router bgp 65001", " address-family ipv4 unicast"]
    for i in range(NUNI):
        lines.append("  {}network {}".format(no, _uni_prefix(i)))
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


def _session_open(router, target, ip):
    """Whether target has a session to ip; None where `show bmp` does not
    show target: a failed show is no closed session."""
    out = router.vtysh_cmd("show bmp")
    if 'Targets "{}":'.format(target) not in out:
        logger.info("show bmp lacks target %s: %s" % (target, out))
        return None
    return ip in _parse_bmp_clients(router)


def _sync_starts(router, ip):
    """How often bgpd logged the start of an IPv4 VPN table sync to the
    collector at ip."""
    text = router.run("cat {}/bgpd.log".format(router.gearlogdir))
    pattern = re.compile(r"bmp\[.*{}.*\] IPv4 vpn sending table".format(re.escape(ip)))
    return sum(1 for line in text.splitlines() if pattern.search(line))


def _configure(router, text):
    "Configures text at router; fails where vtysh refuses a line of it."
    out = router.vtysh_cmd("configure terminal\n" + text + "end\n")
    refused = [line for line in out.splitlines() if "%" in line]
    assert not refused, "r1 refused {!r}: {}".format(text, refused)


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


def _held_monsent(router, ip):
    """Waits until the session to ip, its collector held, stands still with
    data queued, and returns its MonSent."""
    seen = []

    def check():
        client = _parse_bmp_clients(router).get(ip)
        logger.info("bmp session to %s: %s" % (ip, client))
        if client is None or (client["byteq"] == 0 and client["byteqkernel"] == 0):
            seen.clear()
            return False
        seen.append(client["monsent"])
        return len(seen) >= 3 and seen[-1] == seen[-2] == seen[-3]

    _, ok = topotest.run_and_expect(check, True, count=60, wait=1)
    assert ok, "the session to %s does not stand still" % ip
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
    want = {(None, _uni_prefix(i)) for i in range(NUNI)} | {
        (RD, _vpn_prefix(RD, i)) for i in range(NVPN)
    }

    def routes_logged():
        got = _fast_locrib_updates(tgen)
        diff = {
            "missing": sorted(want - set(got), key=str),
            "extra": sorted(set(got) - want, key=str),
            "repeated": sorted((k for k, n in got.items() if n > 1), key=str),
        }
        logger.info(
            "bmp_fast: %d routes missing, %d not r1's, %d more than once"
            % (len(diff["missing"]), len(diff["extra"]), len(diff["repeated"]))
        )
        return diff

    clean = {"missing": [], "extra": [], "repeated": []}
    _, got = topotest.run_and_expect(routes_logged, clean, count=120, wait=1)
    assert got == clean, (
        "bmp_fast did not get r1's routes once each: %d missing, first %s; "
        "%d not r1's, first %s; %d more than once, first %s"
        % (
            len(got["missing"]),
            got["missing"][:3],
            len(got["extra"]),
            got["extra"][:3],
            len(got["repeated"]),
            got["repeated"][:3],
        )
    )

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
    _wait_monsent(r1, SLOW_IP, 1, NVPN - 500, "first walk")

    # hold the collector: the walk stops where it is, and what the session
    # counts from here on is the restarted walk's
    assert _signal_collector(tgen, "bmp_slow", signal.SIGSTOP), "bmp_slow not held"
    try:
        restart = _held_monsent(r1, SLOW_IP)
        logger.info("first walk: MonSent %d of %d VPN routes" % (restart, NVPN))
        assert 1 <= restart < NVPN, (
            "the first walk does not stand in the RD's table: %d messages" % restart
        )
        # restart the sync of IPv4 VPN while it stands in the RD's table
        starts = _sync_starts(r1, SLOW_IP)
        assert starts >= 1, "bgpd logged no start of the sync to %s" % SLOW_IP
        _configure(
            r1,
            "router bgp 65001\nbmp targets slow\n"
            "bmp monitor ipv4 vpn post-policy\nexit\nexit\n",
        )
    finally:
        _signal_collector(tgen, "bmp_slow", signal.SIGCONT)

    # the monitoring change started a new sync of IPv4 VPN: the messages
    # counted from here on are that walk's
    _, got = topotest.run_and_expect(
        lambda: _sync_starts(r1, SLOW_IP), starts + 1, count=60, wait=1
    )
    assert got == starts + 1, "bgpd started %d syncs to %s after the change, not 1" % (
        got - starts,
        SLOW_IP,
    )

    # the restarted walk sends a Loc-RIB and a post-policy message for each
    # route: a message after the restart and fewer than NVPN of them put it
    # in the RD's table, holding the RD's node
    _wait_monsent(r1, SLOW_IP, restart, restart + NVPN, "restarted walk")

    # hold the collector again and close the session while the restarted
    # walk stands in the RD's table
    assert _signal_collector(tgen, "bmp_slow", signal.SIGSTOP), "bmp_slow not held"
    try:
        cut = _held_monsent(r1, SLOW_IP)
        logger.info("restarted walk: %d messages" % (cut - restart))
        assert (
            restart < cut < restart + NVPN
        ), "the restarted walk does not stand in the RD's table: %d messages" % (
            cut - restart
        )
        _configure(
            r1,
            "router bgp 65001\nbmp targets slow\n"
            "no bmp connect {} port {} min-retry 1000 max-retry 10000\n"
            "exit\nexit\n".format(SLOW_IP, BMP_PORT),
        )

        _, still_open = topotest.run_and_expect(
            lambda: _session_open(r1, "slow", SLOW_IP), False, count=30, wait=1
        )
        assert still_open is False, "the session to %s did not close: %s" % (
            SLOW_IP,
            still_open,
        )
    finally:
        _signal_collector(tgen, "bmp_slow", signal.SIGCONT)

    _set_routes(r1, False)
    _expect_counts(r1, REFERENCE, "after a sync cut in the VPN table")

    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nno bmp targets slow\nexit\nend\n"
    )


def test_walk_leaves_emptied_rd():
    """The walk of a session stands in RD 7:7's table, held there by the
    collector, while all of that RD's routes are removed: the table cannot
    go while the walk holds the RD's node. The collector is released and the
    walk goes on to RD 7:8. After 7:8's routes are removed too, bgpd holds
    the reference counts: the walk gave back the emptied RD's node in a way
    that let its table go."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held = tgen.gears["bmp_held"]
    log_file = _held_log(tgen)

    _set_vpn_routes(r1, RD, NVPN, True)
    _set_vpn_routes(r1, RD_NEXT, NNEXT, True)
    _expect_vpn_rd_counts(r1, {RD: NVPN, RD_NEXT: NNEXT}, "routes added")

    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 bmp targets held
  bmp monitor ipv4 vpn loc-rib
  bmp connect {} port {} min-retry 1000 max-retry 10000
 exit
exit
end
""".format(
            HELD_IP, BMP_PORT
        )
    )
    every = {(RD, _vpn_prefix(RD, i)) for i in range(NVPN)} | {
        (RD_NEXT, _vpn_prefix(RD_NEXT, i)) for i in range(NNEXT)
    }

    def first_walk_missing():
        return len(every - _locrib_routes(tgen, "bmp_held", log_file))

    _, missing = topotest.run_and_expect(first_walk_missing, 0, count=120, wait=1)
    assert missing == 0, "bmp_held did not get %d of r1's VPN routes" % missing
    base_seq = max(m.get("seq", -1) for m in _logged(tgen, "bmp_held", log_file))

    # nothing changes until the restart: what the session sends from here
    # on is the restarted walk's
    restart = _monsent(r1, HELD_IP)
    assert restart is not None, "the session to %s is gone" % HELD_IP
    assert held.hold(), "bmp_held could not be held"
    try:
        # restart the sync of IPv4 VPN: the walk starts in RD 7:7, the first
        # RD, and stops there when the socket buffers are full
        r1.vtysh_cmd(
            "configure terminal\nrouter bgp 65001\nbmp targets held\n"
            "bmp monitor ipv4 vpn post-policy\nexit\nexit\nend\n"
        )
        seen = []

        def standing():
            client = _parse_bmp_clients(r1).get(HELD_IP)
            logger.info("bmp session to %s: %s" % (HELD_IP, client))
            if client is None or (client["byteq"] == 0 and client["byteqkernel"] == 0):
                seen.clear()
                return False
            seen.append(client["monsent"])
            return len(seen) >= 3 and seen[-1] == seen[-2] == seen[-3]

        _, ok = topotest.run_and_expect(standing, True, count=60, wait=1)
        assert ok, "the session to %s does not stand still" % HELD_IP
        sent = seen[-1] - restart
        logger.info("held after %d messages of the restarted walk" % sent)
        # at least one route sent and fewer messages than RD 7:7 has routes:
        # the walk stands in 7:7's table and holds its RD's node
        assert (
            1 <= sent < NVPN
        ), "the walk does not stand in RD %s: %d messages after the restart" % (
            RD,
            sent,
        )

        # no route of 7:7 is left, and its table is still there: the walk
        # holds its RD's node, so the release of emptied RD tables passed it
        # over
        _set_vpn_routes(r1, RD, NVPN, False)
        _expect_vpn_rd_counts(
            r1, {RD: 0, RD_NEXT: NNEXT}, "RD %s emptied while held" % RD
        )
        # the deletions are processed and the release of emptied RD tables
        # has passed over the table whose RD's node the walk holds
        _settled_counts(r1)
    finally:
        held.release()

    # the walk left the emptied RD for 7:8: all of 7:8's routes after the
    # restart
    want = {(RD_NEXT, _vpn_prefix(RD_NEXT, i)) for i in range(NNEXT)}

    def next_rd_missing():
        return len(want - _locrib_routes(tgen, "bmp_held", log_file, base_seq))

    _, missing = topotest.run_and_expect(next_rd_missing, 0, count=120, wait=1)
    assert missing == 0, "the walk did not send %d routes of RD %s" % (
        missing,
        RD_NEXT,
    )
    # the walk gave the emptied RD's node back: its table went
    _expect_vpn_rd_counts(r1, {RD_NEXT: NNEXT}, "the walk left RD %s" % RD)

    _set_vpn_routes(r1, RD_NEXT, NNEXT, False)
    _expect_counts(r1, REFERENCE, "after a walk left an emptied RD")
    _expect_vpn_rd_counts(r1, {}, "all routes removed")

    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nno bmp targets held\nexit\nend\n"
    )


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
