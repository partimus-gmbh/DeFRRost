#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd of a route reflector, or of a leaf behind it, restarts gracefully: no leaf
loses a host of the other one.

    h2 -- r2 --+-- s1 --+-- r3 -- h3
               |        |
               +-- r1 --+

r1 reflects the EVPN routes between the leaves r2 and r3 and has no VXLAN device.
Each leaf has HOSTS hosts in bd200, one of them is a real one, h2 and h3. What
they send each other does not cross r1.

- The sessions run between the addresses of the link. The VTEP addresses are
  next hops then that nobody at r1 has asked zebra about before the first route.
- The sessions run between the loopback addresses, which are the VTEP addresses.
  The reflector has the answers before a session comes up. A leaf has the
  one about the reflector, and has to ask about the other leaf.

zebra answers at once when it has nothing else to do, and in some of the restarts
only BUSY seconds after the last End-of-RIB came.

The neighbors reach bgpd again when it has loaded its configuration, but for the
restart in which they are early. A filter does that: a neighbor whose session is
shut down keeps nothing for the restarter.

The restarter waits for the End-of-RIB of its neighbors, selects its routes and
sends them, and then its own End-of-RIB. At that a neighbor drops what it
kept from before the restart and did not get again (RFC 4724, section 4.2). A leaf
that restarts tells zebra in the same way when its routes are complete.

The reflector boots, too: its zebra is new and has nothing of before. No frame goes by
what it forwards itself, so it restarts then as when its bgpd alone is new.

A monitor of the kernel's MAC addresses runs at both leaves from before the stop of
bgpd to the end, and h3 pings h2. One host of r3 goes while bgpd is stopped: it is
the only one that r2's kernel deletes.
"""

import datetime
import json
import os
import re
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.in_memory import InMemory
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

HOSTS = 1000
LEAVES = {"r2": "r3", "r3": "r2"}
ROUTERS = ("r1", "r2", "r3")
VTEP = {name: "10.0.0.%s" % name[1] for name in ROUTERS}
LINK = {name: "192.168.1.%s" % name[1] for name in ROUTERS}
SESSIONS = {"link": LINK, "loopback": VTEP}
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
MODE = "/frr-bgp:bgp/all-instances/graceful-restart/mode"
FLOOD = "00:00:00:00:00:00"
SENTINEL = "02:00:00:00:ff:01"
# a ping each 20 ms, and how many may be lost to the load of the runner
INTERVAL = 0.02
LOST = 10
# how long a busy zebra leaves bgpd without an answer behind the last End-of-RIB
BUSY = 3
# who restarts, between which addresses the sessions run, and "busy" for a zebra that
# is, "early" for neighbors that reach bgpd while it loads its configuration, "boot" for
# a zebra that is new as well
RESTARTS = [
    pytest.param("r1", "link", "", id="reflector-link"),
    pytest.param("r1", "loopback", "", id="reflector-loopback"),
    pytest.param("r1", "link", "busy", id="reflector-link-busy-zebra"),
    pytest.param("r1", "loopback", "early", id="reflector-loopback-early-neighbors"),
    pytest.param("r1", "link", "boot", id="reflector-link-boot"),
    pytest.param("r1", "loopback", "boot", id="reflector-loopback-boot"),
    pytest.param("r2", "link", "", id="leaf-link"),
    pytest.param("r2", "loopback", "", id="leaf-loopback"),
    pytest.param("r2", "loopback", "busy", id="leaf-loopback-busy-zebra"),
]
# the configuration is loaded again
LOADED = "GR peer_unshut_after_cfg: All peers in VRF default "
# what a restart leaves for the tests after it
SEEN = {}


def _mac(leaf, number):
    "The MAC address of the host with this number behind leaf."
    return "02:aa:0%s:00:%02x:%02x" % ((leaf[1],) + divmod(number, 256))


MACS = {leaf: {_mac(leaf, number) for number in range(HOSTS)} for leaf in LEAVES}
# h2 and h3 are the last ones
REAL = {leaf: _mac(leaf, HOSTS - 1) for leaf in LEAVES}
# the host that r3 loses during a restart
GONE = _mac("r3", 0)


def build_topo(tgen):
    for name in ROUTERS:
        tgen.add_router(name)
    underlay = tgen.add_switch("s1")
    for name in ROUTERS:
        underlay.add_link(tgen.gears[name])
    for leaf in LEAVES:
        host = "h" + leaf[1]
        tgen.add_host(host, "10.20.0.%s/24" % leaf[1], "via 10.20.0.1")
        lan = tgen.add_switch("s" + leaf[1])
        lan.add_link(tgen.gears[leaf])
        lan.add_link(tgen.gears[host])


def _leaf(router):
    "The bridge of bd200 with the port of the real host and that of the others."
    name = router.name
    for command in (
        "ip link add br200 type bridge stp_state 0",
        "ip link add vxlan200 type vxlan id 200 dstport 4789 local %s nolearning"
        % VTEP[name],
        "ip link set vxlan200 master br200 addrgenmode none",
        "bridge link set dev vxlan200 learning off",
        "ip link add hosts type dummy",
        "ip link set hosts master br200",
        "ip link set %s-eth1 master br200" % name,
        # the hosts are the entries below and no other
        "bridge link set dev %s-eth1 learning off" % name,
        "ip link set br200 up",
        "ip link set vxlan200 up",
        "ip link set hosts up",
        # for the sentinel of the monitor: a bridge that is in no service
        "ip link add brmon type bridge stp_state 0",
        "ip link add dmon type dummy",
        "ip link set dmon master brmon",
        "ip link set brmon up",
        "ip link set dmon up",
    ):
        router.cmd_raises(command)
    batch = os.path.join(router.gearlogdir, "hosts")
    with open(batch, "w") as f:
        for mac in sorted(MACS[name]):
            port = "%s-eth1" % name if mac == REAL[name] else "hosts"
            f.write("fdb add %s dev %s master static\n" % (mac, port))
    router.cmd_raises("bridge -batch %s" % batch)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name in ROUTERS:
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    for leaf, other in LEAVES.items():
        host = tgen.gears["h" + leaf[1]]
        device = "%s-eth0" % host.name
        host.cmd_raises("ip link set %s address %s" % (device, REAL[leaf]))
        host.cmd_raises("ip addr replace 10.20.0.%s/24 dev %s" % (leaf[1], device))
        host.cmd_raises(
            "ip neigh replace 10.20.0.%s lladdr %s dev %s nud permanent"
            % (other[1], REAL[other], device)
        )
        _leaf(tgen.gears[leaf])
    tgen.start_router()
    for name in ROUTERS:
        for other in set(ROUTERS) - {name}:
            topotest.add_kernel_route(
                tgen.gears[name],
                "%s/32 via %s src %s" % (VTEP[other], LINK[other], VTEP[name]),
            )


def teardown_module(_mod):
    get_topogen().stop_topology()


def _expect(func, want, what, count=60, wait=1):
    ok, got = topotest.run_and_expect(func, want, count=count, wait=wait)
    assert ok, "%s: %s, not %s" % (what, str(got)[:500], str(want)[:500])


class Log:
    "What bgpd of a router logs from now on."

    def __init__(self, router):
        self.path = os.path.join(router.gearlogdir, "bgpd.log")
        self.start = os.path.getsize(self.path) if os.path.exists(self.path) else 0

    def text(self):
        with open(self.path, errors="replace") as f:
            f.seek(self.start)
            return f.read()

    def has(self, line):
        return line in self.text()


# bgpd's logs from its last start on
LOGS = {}


def _windows_end():
    """No router is in its startup window any more: a restarter waits for the
    End-of-RIB of a neighbor only if its OPEN does not say that it restarts."""
    gears = get_topogen().gears
    ended = "VRF default: Startup timer expired"
    left = [name for name in ROUTERS if name not in LOGS or not LOGS[name].has(ended)]
    for name in left:
        LOGS[name] = Log(gears[name])
        bgp = {"frr-bgp:bgp": {"admin-state": "disable"}}
        edit_ok(gears[name], "merge", BGP, bgp)
        # it starts the window again, with the time of the configuration
        edit_ok(gears[name], "remove", BGP + "/admin-state")
    for name in left:
        _expect(
            lambda: LOGS[name].has(ended), True, "%s's startup window" % name, count=60
        )


def _rows(leaf):
    "The MAC addresses leaf's kernel has behind the other leaf's VTEP address"
    router = get_topogen().gears[leaf]
    rows = json.loads(router.cmd_raises("bridge -j fdb show dev vxlan200") or "[]")
    return {row["mac"] for row in rows if row.get("dst") == VTEP[LEAVES[leaf]]}


def _missing(gone=()):
    "How many rows each leaf's kernel lacks, and how many it has too many."
    got = {}
    for leaf, other in LEAVES.items():
        rows, want = _rows(leaf), (MACS[other] | {FLOOD}) - set(gone)
        got[leaf] = (len(want - rows), len(rows - want))
    return got


NONE = {leaf: (0, 0) for leaf in LEAVES}


def _all_there(what, gone=()):
    "Both kernels have all rows, in five looks in a row."
    looks = []

    def rests():
        looks.append(_missing(gone))
        return looks[-5:]

    # longer than select-defer-time: a restart that waits for it is judged too
    _expect(rests, [NONE] * 5, what, count=150)


def _session(name, address):
    """name's session to its neighbor address: its state, whether graceful restart
    is negotiated and whether the neighbor says that it restarted itself"""
    router = get_topogen().gears[name]
    shown = router.vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
    peer = shown.get(address, {})
    capabilities = peer.get("neighborCapabilities", {})
    return (
        peer.get("bgpState"),
        capabilities.get("gracefulRestart") == "advertisedAndReceived",
        bool(capabilities.get("rBitReceived")),
    )


READY = ("Established", True, False)


def _neighbors(name):
    return LEAVES if name == "r1" else ("r1",)


def _sessions(session, restarter):
    """The fabric has the sessions of this name only, and restarter is the only
    graceful restarter. The change of the mode starts its sessions anew."""
    gears = get_topogen().gears
    for name in ROUTERS:
        edit_ok(gears[name], "remove", MODE)
        neighbors = []
        for other in _neighbors(name):
            for key, addresses in SESSIONS.items():
                if key != session:
                    path = BGP + "/neighbor[address='%s']" % addresses[other]
                    edit_ok(gears[name], "remove", path)
            neighbor = {"address": SESSIONS[session][other], "remote-as": 65000}
            if name == "r1":
                client = {"l2vpn-evpn": {"route-reflector-client": True}}
                neighbor["address-family"] = client
            neighbors.append(neighbor)
        edit_ok(gears[name], "merge", BGP, {"frr-bgp:bgp": {"neighbor": neighbors}})
    _all_there("the hosts with the sessions of %s" % session)
    instances = {"all-instances": {"graceful-restart": {"mode": "restarter"}}}
    edit_ok(gears[restarter], "merge", "/frr-bgp:bgp", {"frr-bgp:bgp": instances})
    for other in _neighbors(restarter):
        _expect(
            lambda: _session(restarter, SESSIONS[session][other]),
            READY,
            "the session to %s before the restart" % other,
            count=90,
        )
    # zebra keeps what came in the very second in which bgpd stops
    _all_there("the hosts before the restart")


class Monitor:
    "The kernel's messages about the MAC addresses of leaf, from start() to stop()"

    def __init__(self, tgen, leaf, name):
        self.net = tgen.net[leaf]
        self.vtep = VTEP[LEAVES[leaf]]
        self.name = "fdb-monitor-%s.log" % name
        # a monitor that the disk holds up misses changes
        self.files = InMemory(os.path.join(tgen.logdir, leaf))
        self.proc = None

    @property
    def path(self):
        return self.files.path(self.name)

    def start(self):
        pid = self.net.cmd(
            "stdbuf -oL timeout 900 bridge -timestamp monitor fdb > %s 2>&1 & echo $!"
            % self.path
        ).strip()

        def claim():
            self.proc = self.net.claim_process(pid, "timeout")
            return self.proc is not None

        _expect(claim, True, "the monitor starts", count=100, wait=0.05)
        _expect(self._sees, True, "the monitor reports", count=30, wait=0.5)

    def _sees(self):
        with open(self.path) as f:
            if SENTINEL in f.read():
                return True
        for verb in ("add", "del"):
            self.net.cmd("bridge fdb %s %s dev dmon master static" % (verb, SENTINEL))
        return False

    def stop(self):
        self.proc.stop()
        self.proc.close()
        self.files.keep()

    def away(self):
        """The MAC addresses that were deleted from the VXLAN device, and from when
        to when: the second is None if one did not come back"""
        with open(self.path) as f:
            text = f.read()
        assert "netlink receive error" not in text, "the monitor missed changes"
        row = re.compile(
            r"^Timestamp: \S+ (\S+ +\S+ \S+ \S+) (\d+) usec\n"
            r"(Deleted )?(\S+) dev vxlan200 dst %s " % re.escape(self.vtep),
            re.MULTILINE,
        )
        away = {}
        for second, micro, deleted, mac in row.findall(text):
            now = datetime.datetime.strptime(second, "%b %d %H:%M:%S %Y")
            now += datetime.timedelta(microseconds=int(micro))
            if deleted:
                away.setdefault(mac, [now, None])[1] = None
            elif mac in away:
                away[mac][1] = now
        return away


class Pings:
    "h3 pings h2 every INTERVAL seconds, from now to stop()."

    def __init__(self, tgen, name):
        host = tgen.gears["h3"]
        self.path = os.path.join(host.gearlogdir, "ping-%s.txt" % name)
        command = "exec stdbuf -oL ping -n -i %s -W 1 10.20.0.2 > %s 2>&1"
        self.process = host.popen(["bash", "-c", command % (INTERVAL, self.path)])
        self.goes_on()

    def _answered(self):
        if not os.path.exists(self.path):
            return []
        with open(self.path) as f:
            return [
                int(number) for number in re.findall(r"icmp_seq=(\d+) ttl", f.read())
            ]

    def goes_on(self):
        "Ten more answers come."
        before = len(self._answered())
        _expect(
            lambda: len(self._answered()) >= before + 10, True, "h2 answers", wait=0.5
        )

    def stop(self):
        "How many had no answer, and for how many seconds in a row at most."
        self.goes_on()
        self.process.terminate()
        self.process.wait(timeout=10)
        got = sorted(set(self._answered()))
        steps = [after - before - 1 for before, after in zip(got, got[1:])]
        return sum(steps), max(steps) * INTERVAL


def _before_the_end(log, address, macs):
    """How many of macs bgpd heard of from address before the End-of-RIB from there,
    by its log. None without an End-of-RIB."""
    end = "rcvd End-of-RIB for L2VPN EVPN from %s " % address
    heard = set()
    for line in log.text().splitlines():
        if end in line:
            return len(heard & macs)
        if "%s(" % address in line and " rcvd " in line:
            heard.update(re.findall(r"\[48\]:\[([0-9a-f:]{17})\]", line))
    return None


def _behind(log, leaves):
    """For which of leaves bgpd had zebra's answer about the VTEP address only behind
    the last End-of-RIB, by its log"""
    lines = log.text().splitlines()
    ends = [n for n, line in enumerate(lines) if "rcvd End-of-RIB for L2VPN" in line]
    got = []
    for leaf in leaves:
        answer = "Rcvd NH update %s/32" % VTEP[leaf]
        first = [n for n, line in enumerate(lines) if answer in line][:1]
        if first and first[0] > ends[-1]:
            got.append(leaf)
    return got


def _ends(log):
    "From how many neighbors bgpd has got End-of-RIB, by its log"
    return len(
        set(re.findall(r"rcvd End-of-RIB for L2VPN EVPN from (\S+)", log.text()))
    )


def _bgp_held(router, held):
    "router and its neighbors do not reach each other's BGP port, or do again."
    if not held:
        router.net.cmd_status("nft delete table inet hold", warn=False)
        return
    router.cmd_raises("nft add table inet hold")
    for hook in ("input", "output"):
        chain = "{ type filter hook %s priority 0; }" % hook
        router.cmd_raises("nft 'add chain inet hold %s %s'" % (hook, chain))
        router.cmd_raises("nft add rule inet hold %s tcp dport 179 drop" % hook)


def _name(restarter, session, way):
    return "%s-%s%s" % (restarter, session, "-" + way if way else "")


class Busy:
    """zebra of router does nothing while the block runs. An answer that bgpd waits
    for is late then, as it is when zebra has much to do."""

    def __init__(self, router):
        self.zebra = router.claim_locked_pidfile("/var/run/frr/zebra.pid")
        assert self.zebra is not None, "zebra does not run"

    def __enter__(self):
        assert self.zebra.signal(signal.SIGSTOP), "zebra exited"

    def __exit__(self, *_):
        continued = self.zebra.signal(signal.SIGCONT)
        self.zebra.close()
        assert continued, "zebra exited"


def _host(verb):
    "r3 has the host GONE from now on (add), or not (del)."
    r3 = get_topogen().gears["r3"]
    r3.cmd_raises("bridge fdb %s %s dev hosts master static" % (verb, GONE))


def test_start():
    "The startup window of every router has ended"
    _windows_end()


@pytest.mark.parametrize("restarter, session, way", RESTARTS)
def test_restart(restarter, session, way):
    """The restart comes to its end: both leaves have all hosts of the other one,
    but for the one that went"""
    tgen = get_topogen()
    assert not tgen.gears[restarter].check_router_running()
    _windows_end()
    _sessions(session, restarter)
    name = _name(restarter, session, way)
    monitors = {leaf: Monitor(tgen, leaf, name) for leaf in LEAVES}
    for monitor in monitors.values():
        monitor.start()
    pings = Pings(tgen, name)
    address = SESSIONS[session][restarter]
    others = {other: Log(tgen.gears[other]) for other in _neighbors(restarter)}
    end = "rcvd End-of-RIB for L2VPN EVPN from %s " % address
    try:
        LOGS[restarter] = Log(tgen.gears[restarter])
        daemons = ["zebra", "bgpd"] if way == "boot" else ["bgpd"]
        kill_router_daemons(tgen, restarter, daemons, save_config=False)
        _host("del")
        if way != "early":
            _bgp_held(tgen.gears[restarter], True)
        try:
            start_router_daemons(tgen, restarter, daemons)
            _expect(lambda: LOGS[restarter].has(LOADED), True, "the load of bgpd")
            if way == "busy":
                with Busy(tgen.gears[restarter]):
                    _bgp_held(tgen.gears[restarter], False)
                    _expect(
                        lambda: _ends(LOGS[restarter]),
                        len(others),
                        "End-of-RIB of the neighbors",
                        count=90,
                    )
                    topotest.sleep(BUSY, "bgpd has no answer")
        finally:
            _bgp_held(tgen.gears[restarter], False)
        for other, log in others.items():
            _expect(
                lambda: _session(restarter, SESSIONS[session][other]),
                READY,
                "the session to %s after the restart" % other,
                count=90,
            )
            _expect(lambda: log.has(end), True, "End-of-RIB at %s" % other, count=180)
        _all_there("the hosts after the restart", gone=[GONE])
    finally:
        lost, longest = pings.stop()
        for monitor in monitors.values():
            monitor.stop()
        _host("add")
    away = {leaf: monitor.away() for leaf, monitor in monitors.items()}
    # what h2 and h3 lost, and what each leaf's kernel lost and got again
    away["r2"].pop(GONE, None)
    heard = {}
    for other, log in others.items():
        # a leaf hears of the other leaf's hosts, the reflector of the restarter's
        leaf = LEAVES[other] if other in LEAVES else restarter
        heard[other] = _before_the_end(log, address, MACS[leaf] - {GONE}), leaf
    SEEN[name] = {"away": away, "heard": heard, "lost": lost, "longest": longest}
    logger.info(
        "restart %s: answers behind End-of-RIB %s, %d pings lost, %.2f s in a row, "
        "hosts before End-of-RIB %s, %s",
        name,
        _behind(LOGS[restarter], set(LEAVES) - {restarter}),
        lost,
        longest,
        {other: count for other, (count, _) in heard.items()},
        {leaf: _told(rows) for leaf, rows in away.items()},
    )


def _told(rows):
    "rows, what Monitor.stop() gives, in a few words."
    if not rows:
        return "no row deleted"
    back = [ends for ends in rows.values() if ends[1]]
    if not back:
        return "%d rows deleted, none came back" % len(rows)
    longest = max((end - begin).total_seconds() for begin, end in back)
    first, last = min(begin for begin, _ in back), max(end for _, end in back)
    return (
        "%d rows deleted, %d came back, each after at most %.3f s, all after %.3f s"
        % (
            len(rows),
            len(back),
            longest,
            (last - first).total_seconds(),
        )
    )


def _seen(restarter, session, way):
    name = _name(restarter, session, way)
    assert name in SEEN, "the restart did not come to its end"
    return SEEN[name]


@pytest.mark.parametrize("restarter, session, way", RESTARTS)
def test_end_of_rib_is_behind_the_routes(restarter, session, way):
    "Each neighbor of the restarter has heard of all hosts when End-of-RIB comes"
    for other, (count, leaf) in _seen(restarter, session, way)["heard"].items():
        want = len(MACS[leaf] - {GONE})
        assert count == want, "%s had %s of the %d hosts of %s at End-of-RIB" % (
            other,
            count,
            want,
            leaf,
        )


@pytest.mark.parametrize("restarter, session, way", RESTARTS)
def test_hosts_stay(restarter, session, way):
    "No host that is still there leaves a kernel, nor the entry for the flooding"
    away = _seen(restarter, session, way)["away"]
    told = ["%s: %s" % (leaf, _told(rows)) for leaf, rows in away.items() if rows]
    assert not told, "; ".join(told)


@pytest.mark.parametrize("restarter, session, way", RESTARTS)
def test_frames_arrive(restarter, session, way):
    "What h3 sends to h2 arrives, and the answers"
    seen = _seen(restarter, session, way)
    assert seen["lost"] <= LOST, "%d pings lost, for %.2f s in a row" % (
        seen["lost"],
        seen["longest"],
    )


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
