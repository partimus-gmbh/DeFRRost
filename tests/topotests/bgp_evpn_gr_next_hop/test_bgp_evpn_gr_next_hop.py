#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd restarts gracefully and tells zebra that its routes are complete before
zebra has them: zebra then removes MAC addresses that r2 still has.

r1 is the restarter, r2 its only neighbor. Both are VTEPs of bd200 with
their loopback address, r2 has HOSTS hosts. Nothing holds a message back:
r2's routes are a few large UPDATEs with the End-of-RIB behind them, which
r1's bgpd reads in one turn.

- The session runs between the addresses of the link. r2's VTEP address is
  then a next hop that r1's bgpd asks zebra about when the first route comes.
  At the End-of-RIB it has no answer, so none of the routes is valid yet.
- The session runs between the loopback addresses. bgpd has zebra's answer
  about r2's VTEP address before the session comes up. At the End-of-RIB it
  selects all routes and has sent none of them yet.

Either way no MAC address that r2 keeps is deleted from r1's kernel at any
time. One host of r2 goes while bgpd is stopped: its address is deleted. A
monitor of the kernel's MAC addresses runs from before the stop of bgpd to the
end. bgpd's log says which of the two came first.

zebra looks for what was not sent again about 10 ms after it was told. With
a few hosts their routes come within that time, so r2 has many.
"""

import datetime
import json
import os
import re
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

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

HOSTS = 2000
MACS = {"02:aa:00:00:%02x:%02x" % divmod(number, 256) for number in range(HOSTS)}
VTEP = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
LINK = {"r1": "192.168.1.1", "r2": "192.168.1.2"}
SESSIONS = {"link": LINK, "loopback": VTEP}
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
NEIGHBOR = BGP + "/neighbor[address='%s']"
# the host that r2 loses during a restart
GONE = min(MACS)
SENTINEL = "02:00:00:00:ff:01"


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for name in VTEP:
        router = tgen.gears[name]
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"))
        for command in (
            "ip link add br200 type bridge stp_state 0",
            "ip link add vxlan200 type vxlan id 200 dstport 4789 local %s nolearning"
            % VTEP[name],
            "ip link set vxlan200 master br200 addrgenmode none",
            "bridge link set dev vxlan200 learning off",
            "ip link add hosts type dummy",
            "ip link set hosts master br200",
            "ip link set br200 up",
            "ip link set vxlan200 up",
            "ip link set hosts up",
        ):
            router.cmd_raises(command)
    batch = os.path.join(tgen.gears["r2"].gearlogdir, "hosts")
    with open(batch, "w") as f:
        for mac in sorted(MACS):
            f.write("fdb add %s dev hosts master static\n" % mac)
    tgen.gears["r2"].cmd_raises("bridge -batch %s" % batch)
    tgen.start_router()
    for name, other in (("r1", "r2"), ("r2", "r1")):
        topotest.add_kernel_route(
            tgen.gears[name],
            "%s/32 via %s src %s" % (VTEP[other], LINK[other], VTEP[name]),
        )


def teardown_module(_mod):
    get_topogen().stop_topology()


def _expect(func, want, what, count=60):
    ok, got = topotest.run_and_expect(func, want, count=count, wait=1)
    assert ok, "%s: %s, not %s" % (what, got, want)


def _macs(r1):
    "The MAC addresses r1's kernel has behind r2's VTEP address"
    rows = json.loads(r1.cmd_raises("bridge -j fdb show dev vxlan200") or "[]")
    return {r["mac"] for r in rows if r.get("dst") == VTEP["r2"]} - {
        "00:00:00:00:00:00"
    }


def _session(r1, address):
    """r1's session to r2 at address: its state, and whether r1 is to wait for
    r2, which did not restart itself (RFC 4724, section 4.1)"""
    shown = r1.vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
    peer = shown.get(address, {})
    capabilities = peer.get("neighborCapabilities", {})
    return (
        peer.get("bgpState"),
        capabilities.get("gracefulRestart") == "advertisedAndReceived",
        bool(capabilities.get("rBitReceived")),
    )


READY = ("Established", True, False)


def _restarter(session):
    """r1 has the session of this name only and is a graceful restarter. The
    change of the mode starts the session anew."""
    r1 = get_topogen().gears["r1"]
    edit_ok(r1, "remove", "/frr-bgp:bgp/all-instances/graceful-restart/mode")
    for name, other in (("r1", "r2"), ("r2", "r1")):
        router = get_topogen().gears[name]
        for key, addresses in SESSIONS.items():
            if key != session:
                edit_ok(router, "remove", NEIGHBOR % addresses[other])
        neighbor = {"address": SESSIONS[session][other], "remote-as": 65000}
        edit_ok(router, "merge", BGP, {"frr-bgp:bgp": {"neighbor": [neighbor]}})
    _expect(lambda: _macs(r1), MACS, "r1's MAC addresses", count=90)
    instances = {"all-instances": {"graceful-restart": {"mode": "restarter"}}}
    edit_ok(r1, "merge", "/frr-bgp:bgp", {"frr-bgp:bgp": instances})


def _log(router, daemon):
    path = os.path.join(router.gearlogdir, "%s.log" % daemon)
    with open(path, errors="replace") as f:
        return f.read()


def _host(r2, verb):
    "r2 has the host GONE from now on (add), or not (del)."
    r2.cmd_raises("bridge fdb %s %s dev hosts master static" % (verb, GONE))


def _first(text, line):
    "The number of the first line of text with line in it, None without one."
    for number, got in enumerate(text.splitlines()):
        if line in got:
            return number
    return None


# zebra was told that the EVPN routes are complete and removes the others
SWEEP = "EVPN-GR: Cleaning up stale entries in  default(0)"


class Monitor:
    "The kernel's messages about r1's MAC addresses, from start() to stop()"

    def __init__(self, tgen, name):
        self.net = tgen.net["r1"]
        self.name = "fdb-monitor-%s.log" % name
        # a monitor that the disk holds up misses changes
        self.files = InMemory(os.path.join(tgen.logdir, "r1"))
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

        ok, _ = topotest.run_and_expect(claim, True, count=100, wait=0.05)
        assert ok, "the monitor did not start"
        ok, _ = topotest.run_and_expect(self._sees, True, count=30, wait=0.5)
        assert ok, "the monitor reports nothing: %s" % self.path

    def _sees(self):
        with open(self.path) as f:
            if SENTINEL in f.read():
                return True
        for verb in ("add", "del"):
            self.net.cmd("bridge fdb %s %s dev hosts master static" % (verb, SENTINEL))
        return False

    def stop(self):
        self.proc.stop()
        self.proc.close()
        self.files.keep()
        with open(self.path) as f:
            return f.read()


def _away(text):
    """The MAC addresses of r2 that text, a monitor's output, says were deleted
    from the VXLAN device, and for how many seconds: None if for good"""
    row = re.compile(
        r"^Timestamp: \S+ (\S+ +\S+ \S+ \S+) (\d+) usec\n"
        r"(Deleted )?(\S+) dev vxlan200 dst %s " % re.escape(VTEP["r2"]),
        re.MULTILINE,
    )
    since, away = {}, {}
    for second, micro, deleted, mac in row.findall(text):
        now = datetime.datetime.strptime(second, "%b %d %H:%M:%S %Y")
        now += datetime.timedelta(microseconds=int(micro))
        if mac in MACS - {GONE} and deleted:
            since[mac] = now
            away.setdefault(mac, None)
        elif mac in since:
            gone = (now - since.pop(mac)).total_seconds()
            away[mac] = max(gone, away[mac] or 0)
    away.update({mac: None for mac in since})
    return away


def test_start():
    "r2's own startup window has ended: r1 waits for its End-of-RIB from then on"
    r2 = get_topogen().gears["r2"]
    edit_ok(r2, "remove", BGP + "/admin-state")
    _expect(
        lambda: "VRF default: Startup timer expired" in _log(r2, "bgpd"),
        True,
        "r2's startup window has ended",
    )


@pytest.mark.parametrize("session", SESSIONS)
def test_restart_keeps_the_hosts(session):
    """No MAC address that r2 keeps leaves r1's kernel while r1's bgpd restarts,
    the one of the host that went does"""
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert not r1.check_router_running()
    _restarter(session)
    address = SESSIONS[session]["r2"]
    _expect(lambda: _session(r1, address), READY, "the session before", count=90)
    reads = []

    def rests(want):
        reads.append(_macs(r1) == want)
        return reads[-5:] == [True] * 5

    # zebra keeps what came in the very second in which bgpd stops
    _expect(lambda: rests(MACS), True, "before the restart")
    monitor = Monitor(tgen, session)
    monitor.start()
    try:
        said, heard = _log(r1, "zebra"), _log(r1, "bgpd")
        kill_router_daemons(tgen, "r1", ["bgpd"], save_config=False)
        _host(r2, "del")
        # r2 comes when r1 has loaded the debugs that log zebra's answer
        peer = NEIGHBOR % SESSIONS[session]["r1"]
        shut = {"address": SESSIONS[session]["r1"], "admin-state": "disable"}
        edit_ok(r2, "merge", BGP, {"frr-bgp:bgp": {"neighbor": [shut]}})
        start_router_daemons(tgen, "r1", ["bgpd"])
        edit_ok(r2, "remove", peer + "/admin-state")
        _expect(lambda: _session(r1, address), READY, "the session after", count=90)
        _expect(
            lambda: SWEEP in _log(r1, "zebra")[len(said) :],
            True,
            "zebra has removed what bgpd did not send again",
        )
        reads.clear()
        _expect(
            lambda: rests(MACS - {GONE}),
            True,
            "r2's MAC addresses are there after the restart",
        )
    finally:
        text = monitor.stop()
        _host(r2, "add")
    heard = _log(r1, "bgpd")[len(heard) :]
    end = _first(heard, "rcvd End-of-RIB for L2VPN EVPN from %s" % address)
    answer = _first(heard, "Rcvd NH update %s/32" % VTEP["r2"])
    assert end is not None, "no End-of-RIB in bgpd's log"
    # an answer before the debugs were loaded is in no line
    behind = answer is not None and end < answer
    assert behind == (session == "link"), "End-of-RIB: line %s, the answer: %s" % (
        end,
        answer,
    )
    away = _away(text)
    assert not away, "%d of %d MAC addresses were deleted, for up to %s s" % (
        len(away),
        HOSTS - 1,
        max(away.values()) if None not in away.values() else "more than the test's",
    )


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
