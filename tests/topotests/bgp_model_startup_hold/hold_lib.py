# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A bgpd in model mode holds its neighbours while a load of its
configuration runs (vtysh -b, vtysh -f): a neighbour created from the
begin of the load to its end, and in the second after it, starts no
session and refuses the ones of its peer. At the end all are released
together, and the path-select deferral timers of graceful restart start
there too.

A load begins when its loader arrives: its first line to bgpd
(XFRR_await_configuration) waits for bgpd's first configuration from
mgmtd, so what that configuration creates is created during the load. It
ends at the end mark of the load (XFRR_end_configuration), or when the
vtysh session of the loader closes before it. Without a loader nothing is
held.

r1 runs zebra, mgmtd and bgpd --model with the eBGP neighbours r2 and r3
(bgpd --model each, connect-retry 1 s) and graceful restart. What r1's
bgpd logs with the debugs of neighbour events and of graceful restart
tells the state of each neighbour:

- held: `show bgp neighbors json` shows the neighbour
  heldUntilConfigLoadEnd and Idle, and a session of it that comes in is
  refused ("Incoming BGP connection rejected from N due to configuration
  being currently read in");
- released: "N: released from config-pending hold", then "Started
  path-select deferral timer", then the session (N [FSM] ...
  (OpenConfirm->Established)).
"""

import contextlib
import os
import re
import signal
import subprocess

from lib import topotest
from lib.mgmt_apply_order import apply_state
from lib.mgmt_edit import backend_init_held
from lib.topogen import Topogen
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))

# r1's neighbours, by address
PEERS = {"10.0.1.2": "r2", "10.0.2.3": "r3"}
DEBUGS = ("debug bgp neighbor-events", "debug bgp graceful-restart")
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
BGP_MODULE = "frr-bgp:bgp"

# the lines a load sends bgpd (vtysh/vtysh_config.c, vtysh_read_file())
AWAIT = "XFRR_await_configuration"
LOCK = "configure terminal file-lock"
START = "XFRR_start_configuration"
END = "XFRR_end_configuration"
# a line of a load whose effect a test can see: it tells that the lines
# before it are answered
ACK = "debug bgp zebra"
ACK_SHOWN = "BGP zebra debugging is on"

# lib/vty.c: a line of the loader waits for the first configuration, the
# wait ran out
WAITING = (
    "the first configuration from mgmtd is not applied yet, the command waits for it"
)
GAVE_UP = "the first configuration from mgmtd was not applied within 60 seconds"

RELEASED = re.compile(r"(\S+): released from config-pending hold")
REJECTED = re.compile(
    r"Incoming BGP connection rejected from (\S+) due to configuration "
    r"being currently read in"
)
ESTABLISHED = re.compile(r"(\S+) \[FSM\] \S+ \(\w+->Established\)")
DEFERRAL = "Started path-select deferral timer"


def start(request):
    "The topology of the module, started: frr.conf is loaded (vtysh -f)."
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    return tgen


#
# bgpd's log
#


def log_path(router):
    return os.path.join(router.gearlogdir, "bgpd.log")


def log_offset(router):
    "The size of bgpd's log: the records after it are new."
    try:
        return os.path.getsize(log_path(router))
    except FileNotFoundError:
        return 0


def log_lines(router, offset):
    with open(log_path(router), "rb") as log:
        log.seek(offset)
        return log.read().decode("utf-8", "replace").splitlines()


def events(router, offset):
    """What bgpd logged of its neighbours after offset, in the order of the
    log: ("released" | "rejected" | "established", neighbour) and
    ("deferral", None)."""
    got = []
    for line in log_lines(router, offset):
        for name, pattern in (
            ("released", RELEASED),
            ("rejected", REJECTED),
            ("established", ESTABLISHED),
        ):
            found = pattern.search(line)
            if found and found.group(1) in PEERS:
                got.append((name, found.group(1)))
        if DEFERRAL in line:
            got.append(("deferral", None))
    return got


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_record(router, offset, text):
    "bgpd logs a record with text after offset."
    if any(text in line for line in log_lines(router, offset)):
        return None
    return "bgpd.log has no record with %r" % text


#
# The neighbours
#


def neighbours(router):
    "{neighbour: its JSON at router, None when router has no such neighbour}."
    out = router.vtysh_cmd("show bgp neighbors json", isjson=True)
    return {peer: out.get(peer) for peer in PEERS}


def sessions(router):
    "{neighbour: its state at router, None when router has no such neighbour}."
    return {p: (n or {}).get("bgpState") for p, n in neighbours(router).items()}


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_established(router, peers=tuple(PEERS)):
    """The session of every neighbour of peers is up within 30 s. A
    neighbour held until the bound of a load (600 s) is not."""
    got = sessions(router)
    down = {p: got[p] for p in peers if got[p] != "Established"}
    return None if not down else "sessions not established: %s" % down


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_held(router, peers=tuple(PEERS)):
    """Every neighbour of peers is held: bgpd shows it held until the end
    of the configuration load, and it is Idle."""
    got = neighbours(router)
    free = {
        p: got[p]
        for p in peers
        if not got[p]
        or not got[p].get("heldUntilConfigLoadEnd")
        or got[p].get("bgpState") != "Idle"
    }
    return None if not free else "not held: %s" % free


def released_together(router, offset, peers=tuple(PEERS)):
    """Every neighbour of peers was held and released once after offset,
    all together: each release comes before the deferral timers start, and
    those before the first session of a neighbour comes up."""
    assert wait_established(router, peers) is None
    shown = {p: n for p, n in neighbours(router).items() if p in peers}
    still = [p for p, n in shown.items() if n.get("heldUntilConfigLoadEnd")]
    assert not still, "shown held after the release: %s" % still
    got = events(router, offset)
    released = sorted(p for e, p in got if e == "released")
    assert released == sorted(
        peers
    ), "neighbours released from the hold of the load: %s, held should be %s\n%s" % (
        released,
        sorted(peers),
        got,
    )
    last_release = max(i for i, (e, p) in enumerate(got) if e == "released")
    up = [i for i, (e, p) in enumerate(got) if e == "established" and p in peers]
    early = [got[i][1] for i in up if i < last_release]
    assert not early, "sessions up before the release: %s\n%s" % (early, got)
    deferral = [i for i, (e, p) in enumerate(got) if e == "deferral"]
    assert deferral, "no deferral timer started\n%s" % got
    assert last_release < deferral[0] < up[0], (
        "the deferral timers do not start at the release, before the sessions\n%s" % got
    )


def not_held(router, offset, peers=tuple(PEERS)):
    "No neighbour of peers was held or released after offset."
    got = [(e, p) for e, p in events(router, offset) if p in peers]
    held = [(e, p) for e, p in got if e in ("released", "rejected")]
    assert not held, "held without a load: %s" % held


#
# bgpd
#


def debug_on(router):
    "The debugs of hold_lib in router's bgpd."
    for command in DEBUGS:
        router.vtysh_cmd(command, daemon="bgpd")


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_daemons(router, running, stopped=()):
    "Every daemon of running runs on router, no daemon of stopped does."
    got = [name for name, _ in router.net.listDaemons()]
    wrong = [d for d in running if d not in got] + [d for d in stopped if d in got]
    return None if not wrong else "daemons wrong: %s, running %s" % (wrong, got)


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_connected(router):
    "router's bgpd is connected to mgmtd and has no first configuration."
    state = apply_state(router, "bgpd")
    if not state.get("connected"):
        return "bgpd is not connected to mgmtd: %s" % state
    assert not state.get("initialConfig"), "bgpd has its first configuration"
    return None


@contextlib.contextmanager
def restarted_held(router):
    """router's bgpd stopped and started alone, without a load, its first
    configuration held by mgmtd for the block (backend_init_held()). The
    debugs are on in the new bgpd before. Yields the size of bgpd's log
    at the stop."""
    with backend_init_held(router):
        router.net.killRouterDaemons(["bgpd"])
        offset = log_offset(router)
        error = router.net.startRouterDaemons(["bgpd"], replay_config=False)
        assert error == "", "starting bgpd: %s" % error
        assert wait_connected(router) is None
        debug_on(router)
        yield offset


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_ack(router):
    "bgpd ran the line ACK of a loader."
    shown = router.vtysh_cmd("show debugging", daemon="bgpd")
    return None if ACK_SHOWN in shown else "bgpd did not run %r: %s" % (ACK, shown)


def restore(router):
    """Start every daemon of router that does not run, for a finally. When
    mgmtd does not run, a bgpd that outlived it is stopped first: every
    daemon then starts with mgmtd and frr.conf is loaded."""
    running = [name for name, _ in router.net.listDaemons()]
    if "mgmtd" not in running and "bgpd" in running:
        router.net.killRouterDaemons(["bgpd"])
        running.remove("bgpd")
    missing = [
        name for name, on in router.net.daemons.items() if on and name not in running
    ]
    if missing:
        router.net.startRouterDaemons(missing, replay_config="mgmtd" in missing)


class Loader:
    """A loader of bgpd's configuration that the test drives line by line:
    vtysh -d bgpd reading a pipe, the lines a load sends bgpd. vtysh sends
    a line only after the answer to the one before (vtysh_rl_run()). Its
    shell execs vtysh, so its pidfile names vtysh, which the test holds
    (claim_pidfile()) to kill it."""

    def __init__(self, router):
        self.router = router
        pidfile = os.path.join(router.gearlogdir, "bgpd-loader.pid")
        self.popen = router.net.popen(
            "echo $$ > %s; exec vtysh -d bgpd" % pidfile,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        self.proc = None

        def claimed():
            self.proc = router.net.claim_pidfile(pidfile, "vtysh")
            return None if self.proc else "the loader's vtysh does not run"

        _, why = topotest.run_and_expect(claimed, None, count=50, wait=0.2)
        assert why is None, why

    def send(self, *lines):
        for line in lines:
            self.popen.stdin.write(line + "\n")
        self.popen.stdin.flush()

    def kill(self):
        "SIGKILL the loader and wait for its end."
        proc, self.proc = self.proc, None
        assert self.router.net.signal_process(proc, signal.SIGKILL), "loader gone"
        self.popen.wait(timeout=30)

    def finish(self):
        "End the loader's input and wait for its end."
        self.popen.stdin.close()
        self.popen.wait(timeout=60)
        if self.proc is not None:
            self.proc.close()
            self.proc = None

    def stop(self):
        "For a finally: kill the loader if it still runs."
        if self.popen.poll() is None and self.proc is not None:
            self.kill()
        elif self.proc is not None:
            self.proc.close()
            self.proc = None
