#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A configuration load into a bgpd in model mode that does not have its first
configuration from mgmtd yet.

A model-mode bgpd asks mgmtd for its full configuration first
(mgmt_be_client_cbs.config_first). While mgmtd holds it back (a lock on
running holds up the init of a backend) bgpd has no transaction open, and a
line of a load would run at once: a `match alias` of an alias that only
the first configuration brings would be refused, and the route-map entry
would stay without its match, an entry that matches every route. A line of
a vtysh session waits until the first configuration is applied (lib/vty.c,
vtysh_nb_wait()), at most 60 seconds; without mgmtd it gives up once per
session and says why.
"""

import contextlib
import json
import os
import subprocess

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok, edit_ok, rejections
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BGP = "/frr-bgp:bgp"
BGP_MODULE = "frr-bgp:bgp"
POLICY = "/frr-bgp-policy:bgp-policy"
POLICY_MODULE = "frr-bgp-policy:bgp-policy"
CONF = "/etc/frr/frr.conf"

ALIAS = {"global-admin": 65001, "local-admin": 100, "alias": "CUST"}
ALIAS_LINE = "bgp community alias 65001:100 CUST"

# bgpd's records of the wait for the first configuration (lib/vty.c)
WAITS = "the first configuration from mgmtd is not applied yet"
GAVE_UP = "the first configuration from mgmtd was not applied within"
NO_MGMTD = "no connection to mgmtd"

# the text part of frr.conf that the loads of this module read
TEXT = """log timestamp precision 6
!
interface r1-eth0
 ip address 192.0.2.1/24
exit
!
ip prefix-list FIRST seq 5 permit 192.0.2.0/24
!
route-map IMPORT permit 10
 match alias CUST
exit
!
"""
ROUTE_MAP = "route-map IMPORT permit 10"
MATCH = "match alias CUST"
PREFIX_LIST = "ip prefix-list FIRST seq 5 permit 192.0.2.0/24"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    config_loads_ok(tgen.gears["r1"])
    yield tgen
    tgen.stop_topology()


#
# bgpd's state
#


def local_as(router):
    "The AS of the base instance of router, None when it has none."
    try:
        return json.loads(router.vtysh_cmd("show ip bgp json")).get("localAS")
    except ValueError:
        return None


@retry(retry_timeout=30)
def wait_local_as(router, want):
    got = local_as(router)
    return None if got == want else "AS %s where %s was due" % (got, want)


def state_lines(router):
    out = router.vtysh_cmd("show bgp state-text")
    return [line.strip() for line in out.splitlines()]


@retry(retry_timeout=30)
def wait_state(router, lines):
    "bgpd shows each of lines in its state."
    got = state_lines(router)
    missing = [line for line in lines if line not in got]
    return "bgpd does not show %s: %s" % (missing, got) if missing else None


def bgpd_running(router):
    return router.vtysh_cmd("show running-config", daemon="bgpd")


def entry_lines(running, head):
    "The lines of the block that starts with head in running, without head."
    lines = [line.strip() for line in running.splitlines()]
    if head not in lines:
        return None
    block = []
    for line in lines[lines.index(head) + 1 :]:
        if line in ("exit", "!"):
            break
        block.append(line)
    return block


def seed(router):
    "The instance with AS 65001 and the alias CUST, both from mgmtd."
    edit_ok(router, "replace", BGP, {BGP_MODULE: {"autonomous-system": 65001}})
    edit_ok(router, "replace", POLICY, {POLICY_MODULE: {"community-alias": [ALIAS]}})
    assert wait_local_as(router, 65001) is None
    assert wait_state(router, [ALIAS_LINE]) is None


#
# Daemons
#


def daemon(router, name):
    """The running daemon name of router, held (munet.ownedproc), None when
    none runs: the process that locks the pidfile of name."""
    for found, proc in router.net.listDaemons():
        if found == name:
            return proc
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_exited(popen):
    return None if popen.poll() is not None else "pid %d still runs" % popen.pid


# The wait gives up after 60 seconds (lib/vty.c, VTY_NB_WAIT_SEC).
@retry(retry_timeout=120, retry_sleep=0.5)
def wait_exited_long(popen):
    return None if popen.poll() is not None else "pid %d still runs" % popen.pid


def kill(router, name):
    "SIGKILL the daemon name of router if it runs, and wait for its end."
    router.net.killRouterDaemons([name])


def start(router, names, replay_config=True):
    """Start the daemons names of router, mgmtd first. replay_config=False:
    they take only what mgmtd sends them, frr.conf is not loaded."""
    error = router.net.startRouterDaemons(names, replay_config=replay_config)
    assert error == "", "%s: starting %s: %s" % (router.name, names, error)
    if replay_config:
        config_loads_ok(router)


def restore(router):
    """Start every daemon of router that does not run, for a finally. When
    mgmtd does not run, a bgpd that outlived it is stopped first: every
    daemon then starts with mgmtd and frr.conf is loaded."""
    running = [name for name, _ in router.net.listDaemons()]
    if "mgmtd" not in running and "bgpd" in running:
        kill(router, "bgpd")
        running.remove("bgpd")
    missing = [
        name for name, on in router.net.daemons.items() if on and name not in running
    ]
    if missing:
        router.net.startRouterDaemons(missing, replay_config="mgmtd" in missing)


#
# Logs
#


def log_path(router, name):
    return os.path.join(router.gearlogdir, name + ".log")


def log_offset(router, name):
    "The size of the log of daemon name: the records after it are new."
    try:
        return os.path.getsize(log_path(router, name))
    except FileNotFoundError:
        return 0


def records(router, name, offset, words):
    "The records of the log of name after offset that hold each of words."
    with open(log_path(router, name), "rb") as log:
        log.seek(offset)
        text = log.read().decode("utf-8", "replace")
    return [line for line in text.splitlines() if all(w in line for w in words)]


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_waits_or_ended(router, offset, popen):
    """The load popen waits in bgpd for the first configuration, or it
    ended: one of the two comes first, whichever the code does."""
    if popen.poll() is not None or records(router, "bgpd", offset, (WAITS,)):
        return None
    return "the load neither waits in bgpd nor ended"


#
# The barrier and the files
#


def running_locked(router):
    "Whether the legacy CLI holds the lock on mgmtd's running datastore."
    datastore = None
    for line in router.vtysh_cmd("show mgmt datastore all").splitlines():
        words = line.split()
        if words[:1] == ["DS:"]:
            datastore = words[1:2]
        elif datastore == ["running"] and words[:1] == ["Locked:"]:
            if "legacy-cli" in words:
                return words[1] == "True"
    return False


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_running_locked(router):
    return None if running_locked(router) else "running is not locked"


@contextlib.contextmanager
def barrier(router):
    """Hold up the init of every backend that connects to mgmtd meanwhile:
    a vtysh that talks to mgmtd alone holds `configure terminal file-lock`
    from a pipe that stays open (see test_bgp_model_mgmtd_loss.py,
    barrier())."""
    vtysh = router.net.popen(
        ["vtysh", "-d", "mgmtd"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        vtysh.stdin.write("configure terminal file-lock\n")
        vtysh.stdin.flush()
        assert wait_running_locked(router) is None, "the barrier holds no lock"
        yield
    finally:
        vtysh.stdin.close()
        if wait_exited(vtysh) is not None:
            vtysh.kill()


def write_file(router, path, content):
    "Write a file in router that the daemons can read: mgmtd runs as frr."
    fname = topotest.get_file(content)
    try:
        router.cmd_raises("cp %s %s" % (fname, path))
        router.cmd_raises("chown frr:frr %s && chmod 0644 %s" % (path, path))
    finally:
        os.unlink(fname)


@contextlib.contextmanager
def conf_text(router):
    "frr.conf holds TEXT inside the block, what it held before after it."
    original = router.cmd_raises("cat " + CONF)
    write_file(router, CONF, TEXT)
    try:
        yield
    finally:
        write_file(router, CONF, original)


def service_load(router, path):
    """vtysh -b -d bgpd, as the service script runs it after it started
    bgpd (tools/frrcommon.sh.in), its output into the file path."""
    with open(path, "w") as out:
        return router.net.popen(
            ["vtysh", "-b", "-d", "bgpd"],
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=out,
        )


#
# Tests
#


def test_a_service_load_waits_for_the_first_configuration(tgen):
    """bgpd restarts alone while a file lock on mgmtd's running holds up
    its first configuration, and the service load of frr.conf runs: the
    load waits for the first configuration, and the route-map entry keeps
    its match of the alias that only the first configuration brings."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    seed(r1)
    path = os.path.join(r1.gearlogdir, "service-load.out")
    try:
        with conf_text(r1):
            kill(r1, "bgpd")
            offset = log_offset(r1, "bgpd")
            with barrier(r1):
                start(r1, ["bgpd"], replay_config=False)
                assert local_as(r1) is None, "bgpd has its configuration already"
                load = service_load(r1, path)
                assert wait_waits_or_ended(r1, offset, load) is None
            if wait_exited(load) is not None:
                load.kill()
        with open(path) as text:
            out = text.read()
        assert wait_local_as(r1, 65001) is None
        running = bgpd_running(r1)
        entry = entry_lines(running, ROUTE_MAP)
        why = "match: bgpd runs %r with %s, %r was due\n%s\nload:\n%s" % (
            ROUTE_MAP,
            entry,
            MATCH,
            running,
            out,
        )
        assert entry is not None and MATCH in entry, why
        bad = rejections(out)
        why = "loader output: the load reported %s\n%s" % (bad, out)
        assert not bad, why
        status = load.returncode
        why = "loader status: vtysh -b -d bgpd exited %s\n%s" % (status, out)
        assert status == 0, why
        assert records(r1, "bgpd", offset, (WAITS,)), "the load met no wait"
        assert not records(r1, "bgpd", offset, (GAVE_UP,))
    finally:
        restore(r1)


def test_a_load_without_mgmtd_gives_up_once_and_says_why(tgen):
    """bgpd started while mgmtd does not run waits for mgmtd. A service
    load waits for the first configuration once, gives up after 60 seconds
    with a record that names the missing connection, and runs the file
    without it: it ends, and the lines that need no first configuration
    took."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    seed(r1)
    path = os.path.join(r1.gearlogdir, "load-without-mgmtd.out")
    try:
        with conf_text(r1):
            kill(r1, "bgpd")
            kill(r1, "mgmtd")
            offset = log_offset(r1, "bgpd")
            start(r1, ["bgpd"], replay_config=False)
            load = service_load(r1, path)
            ended = wait_exited_long(load)
            if ended is not None:
                load.kill()
            assert ended is None, "load: vtysh -b -d bgpd still runs after 120 s"
            gave_up = records(r1, "bgpd", offset, (GAVE_UP, NO_MGMTD))
            why = "record: %d records of a wait given up" % len(gave_up)
            assert len(gave_up) == 1, why
            running = bgpd_running(r1)
            why = "bgpd does not run %r\n%s" % (PREFIX_LIST, running)
            assert PREFIX_LIST in running, why
    finally:
        restore(r1)
