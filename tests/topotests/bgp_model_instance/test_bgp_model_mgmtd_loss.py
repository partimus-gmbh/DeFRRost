#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A bgpd in model mode and the loss of its connection to mgmtd.

r1 runs bgpd --model, r2 bgpd --model -n, r3 a classic bgpd. A bgpd in
model mode lives for one connection to mgmtd: when it loses it, it ends
with exit status 75 and a new bgpd takes the configuration of mgmtd, all
of it before any commit. A classic bgpd does not care about mgmtd. vtysh
-b -d bgpd leaves the YANG section of frr.conf to the vtysh that talks to
mgmtd.

A daemon that must take only what mgmtd sends it starts without the load
of frr.conf (startRouterDaemons(replay_config=False)). Log records are
counted after the size the log had before the step. Expected trees are
written here, not read from mgmtd. Every test ends with all daemons
running, also when it fails.
"""

import json
import os
import signal
import subprocess

import pytest
from lib import topotest
from lib.mgmt_edit import (
    backend_init_held,
    config,
    config_loads_ok,
    edit_ok,
    edits_ok,
)
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: r3, a classic bgpd that does not care about mgmtd (line 768)"
    ),
]

CWD = os.path.dirname(os.path.realpath(__file__))
# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
BGP_MODULE = "frr-bgp:bgp"
POLICY = "/frr-bgp-policy:bgp-policy"
POLICY_MODULE = "frr-bgp-policy:bgp-policy"
SERVICES_MODULE = "frr-services:services"
# the key of the BGP of l3vpn default in bgp_trees()
BASE_KEY = "l3vpn default"
CONF = "/etc/frr/frr.conf"
REJECTED = CONF + ".yang-rejected"

# bgpd's record of its end (EC_BGP_MGMTD_LOST), in two parts
LOST = "connection to mgmtd is lost"
STATUS_75 = "exit status 75"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2", "r3")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(extra_daemons=[("bgpd", "--model -n")])
    tgen.gears["r3"].load_frr_config(extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


#
# bgpd's state
#


def daemon_show(router, daemon, command):
    """The output of command in daemon. A daemon vtysh cannot reach or a
    command that fails fails the test: its output is never read as an
    empty answer."""
    status, out, err = router.net.cmd_status(
        "vtysh -d %s -c '%s'" % (daemon, command), warn=False
    )
    assert status == 0, "%s: %s in %s failed (%d): %s%s" % (
        router.name,
        command,
        daemon,
        status,
        out,
        err,
    )
    return out


def json_object(router, command, text):
    "The JSON object of text, the output of command. Anything else fails the test."
    try:
        data = json.loads(text)
    except ValueError as error:
        raise AssertionError(
            "%s: %s: no JSON (%s):\n%s" % (router.name, command, error, text)
        )
    assert isinstance(data, dict), "%s: %s: no JSON object: %s" % (
        router.name,
        command,
        text,
    )
    return data


# The answers of show ip bgp json where bgpd runs no default instance:
# none at all (bgpd/bgp_vty.c, bgp_vty_find_and_parse_afi_safi_bgp()) and
# a hidden one (bgpd/bgp_route.c, bgp_show()).
NO_DEFAULT_INSTANCE = ({"warning": "Default BGP instance not found"}, {})


def local_as(router):
    """The AS of the default instance of router, None when bgpd answers
    that it has none (NO_DEFAULT_INSTANCE). A failed or malformed answer,
    or any other object without localAS, fails the test."""
    command = "show ip bgp json"
    data = json_object(router, command, daemon_show(router, "bgpd", command))
    if data in NO_DEFAULT_INSTANCE:
        return None
    assert isinstance(data.get("localAS"), int), "%s: %s: no localAS: %s" % (
        router.name,
        command,
        data,
    )
    return data["localAS"]


@retry(retry_timeout=30)
def wait_local_as(router, want):
    "bgpd runs the default instance with AS want: a failed show is not yet."
    try:
        got = local_as(router)
    except AssertionError as error:
        return "no answer: %s" % error
    return None if got == want else "AS %s where %s was due" % (got, want)


def state_lines(router):
    """The lines of bgpd's state text. A failed show fails the test: vtysh
    exits 0 for a warning, its '% ...' line is no state. bgpd writes '!'
    also for an empty state, so a blank answer is no state either."""
    command = "show bgp state-text"
    lines = [line.strip() for line in daemon_show(router, "bgpd", command).splitlines()]
    bad = [line for line in lines if line.startswith("%")]
    assert not bad, "%s: %s: %s" % (router.name, command, bad)
    assert "!" in lines, "%s: %s: no state text: %s" % (router.name, command, lines)
    return lines


@retry(retry_timeout=30)
def wait_state(router, lines):
    "bgpd shows each of lines in its state."
    got = state_lines(router)
    missing = [line for line in lines if line not in got]
    return "bgpd does not show %s: %s" % (missing, got) if missing else None


@retry(retry_timeout=30)
def wait_listen_tos(router, want):
    "Every IPv4 socket that listens on port 179 holds the TOS want."
    out = router.cmd("python3 %s 179" % os.path.join(CWD, "listen_tos.py"))
    got = [int(word) for word in out.split()]
    if got and got == [want] * len(got):
        return None
    return "TOS %s where %s was due" % (got, want)


@retry(retry_timeout=30)
def wait_static(router, prefix, present):
    """zebra's RIB has a static route to prefix, or has none. A failed show
    is not yet, it shows no absence."""
    command = "show ip route %s json" % prefix
    try:
        routes = json_object(router, command, daemon_show(router, "zebra", command))
    except AssertionError as error:
        return "no answer: %s" % error
    found = any(route.get("protocol") == "static" for route in routes.get(prefix, []))
    if found == present:
        return None
    return "zebra's RIB %s a static route to %s: %s" % (
        "has no" if present else "still has",
        prefix,
        routes,
    )


#
# The configuration bgpd and mgmtd hold, as trees
#


def pruned(data):
    """data without empty containers and lists, and its lists in one order:
    a list of the model is a set of entries."""
    if isinstance(data, dict):
        out = {key: pruned(value) for key, value in data.items()}
        return {key: value for key, value in out.items() if value not in ({}, [])}
    if isinstance(data, list):
        return sorted(
            (pruned(value) for value in data),
            key=lambda value: json.dumps(value, sort_keys=True),
        )
    return data


def bgp_trees(data):
    """The BGP configuration of a JSON dump of configuration, pruned: the
    BGP of l3vpn default (BASE_KEY), /frr-bgp:bgp (BGP_MODULE) and the
    policy module (POLICY_MODULE), each where it holds something."""
    l3vpns = data.get(SERVICES_MODULE, {}).get("l3vpn", [])
    base = [entry.get(BGP_MODULE) for entry in l3vpns if entry.get("name") == "default"]
    assert len(base) <= 1, "l3vpn default more than once: %s" % l3vpns
    found = {
        BASE_KEY: base[0] if base else None,
        BGP_MODULE: data.get(BGP_MODULE),
        POLICY_MODULE: data.get(POLICY_MODULE),
    }
    return {name: pruned(tree) for name, tree in found.items() if pruned(tree)}


def bgpd_trees(router):
    """What bgpd holds of the BGP modules: its running configuration
    (lib/northbound_cli.c, show configuration running). An empty
    configuration prints an empty object: blank output fails."""
    command = "show configuration running json bgpd"
    data = json_object(router, command, daemon_show(router, "bgpd", command))
    # every top node of a configuration is named by its module
    odd = [key for key in data if ":" not in key]
    assert not odd, "%s: %s: no configuration: %s" % (router.name, command, data)
    return bgp_trees(data)


def mgmtd_trees(router):
    """What mgmtd's running datastore holds of the BGP modules. Running
    always holds r1's interface: an empty answer fails."""
    command = "show mgmt datastore-contents running json"
    data = json_object(router, command, daemon_show(router, "mgmtd", command))
    interfaces = data.get("frr-interface:lib", {}).get("interface", [])
    assert any(
        i.get("name") == "r1-eth0" for i in interfaces
    ), "%s: %s: without r1-eth0: %s" % (router.name, command, data)
    return bgp_trees(data)


@retry(retry_timeout=30)
def wait_bgpd_trees(router, want):
    "bgpd holds the trees want: a failed show is not yet."
    try:
        got = bgpd_trees(router)
    except AssertionError as error:
        return "no answer: %s" % error
    return None if got == pruned(want) else "bgpd holds %s" % got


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


def pid_of(router, name):
    proc = daemon(router, name)
    return proc.pid if proc else None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_daemon(router, name):
    return None if daemon(router, name) else "%s does not run" % name


@retry(retry_timeout=10, retry_sleep=0.5)
def wait_gone(proc):
    return "%s still runs" % proc if proc.running() else None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_exited(popen):
    return None if popen.poll() is not None else "pid %d still runs" % popen.pid


def backends(router):
    "The names of the backends connected to mgmtd."
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return [
        line.split()[1]
        for line in out.splitlines()
        if line.split()[:1] == ["Client:"] and len(line.split()) > 1
    ]


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_backend(router, name, connected=True):
    got = backends(router)
    if (name in got) == connected:
        return None
    return "%s is %sa backend of mgmtd: %s" % (name, "not " if connected else "", got)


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


def all_run(router):
    "Every daemon of router runs (lib/topotest.py, checkRouterRunning())."
    error = router.net.checkRouterRunning()
    assert error == "", error


def seed(router):
    """r1's base: the instance with AS 65001 and no policy data, saved to
    frr.conf. The text part of the fixture's frr.conf has interfaces only."""
    edit_ok(router, "remove", POLICY)
    edit_ok(router, "remove", TOP)
    edit_ok(router, "replace", BGP, {BGP_MODULE: {"autonomous-system": 65001}})
    assert "[OK]" in router.vtysh_cmd("write memory")
    assert wait_local_as(router, 65001) is None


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
def wait_record(router, name, offset, words):
    "The log of name has a record with words after offset."
    if records(router, name, offset, words):
        return None
    return "%s.log has no record with %s" % (name, words)


@retry(retry_timeout=10, retry_sleep=0.5)
def wait_records(router, name, offset, words, count):
    "The log of name has count records with words after offset."
    got = records(router, name, offset, words)
    if len(got) == count:
        return None
    return "%s.log has %d records with %s where %d were due: %s" % (
        name,
        len(got),
        words,
        count,
        got,
    )


#
# Files
#


def write_file(router, path, content):
    "Write a file in router that the daemons can read: mgmtd runs as frr."
    fname = topotest.get_file(content)
    try:
        router.cmd_raises("cp %s %s" % (fname, path))
        router.cmd_raises("chown frr:frr %s && chmod 0644 %s" % (path, path))
    finally:
        os.unlink(fname)


def vtysh_status(router, args):
    status, out, err = router.net.cmd_status("vtysh " + args, warn=False)
    return status, out + err


def foreground_bgpd(router, rc):
    """bgpd started as the framework starts it (lib/topotest.py,
    startRouterDaemons()), but in the foreground, without -d. The shell that
    starts it writes its exit status to the file rc."""
    if os.path.exists(rc):
        os.remove(rc)
    command = "%s %s --command-log-always --log file:%s --log-level debug" % (
        os.path.join(router.net.daemondir, "bgpd"),
        router.net.daemons_options.get("bgpd", ""),
        log_path(router, "bgpd"),
    )
    script = "%s > %s.out 2>&1 < /dev/null; echo $? > %s" % (command, rc, rc)
    return router.net.popen(
        ["sh", "-c", script],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


@retry(retry_timeout=10, retry_sleep=0.5)
def wait_status(rc, want):
    "The file rc holds the exit status want."
    try:
        with open(rc) as status:
            got = status.read().strip()
    except FileNotFoundError:
        got = "none yet"
    if got == str(want):
        return None
    return "exit status %s where %s was due" % (got, want)


#
# Tests
#


def test_a_bgpd_started_before_mgmtd_takes_the_saved_configuration(tgen):
    """A bgpd that starts while mgmtd does not run waits for it: a connect
    that finds no mgmtd is no loss. bgpd keeps its pid and takes what
    mgmtd loads from frr.conf."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in ("r1", "r2", "r3"):
        config_loads_ok(tgen.gears[name])
    r1 = tgen.gears["r1"]
    seed(r1)
    try:
        kill(r1, "bgpd")
        kill(r1, "mgmtd")
        start(r1, ["bgpd"], replay_config=False)
        bgpd = daemon(r1, "bgpd")
        start(r1, ["mgmtd"])
        assert wait_local_as(r1, 65001) is None
        assert bgpd.running(), "bgpd ended while mgmtd started"
        assert pid_of(r1, "bgpd") == bgpd.pid
        all_run(r1)
    finally:
        restore(r1)


def test_bgpd_ends_when_mgmtd_ends(tgen):
    """mgmtd ends alone: bgpd ends with status 75 and says so, zebra and
    staticd reconnect. A new bgpd takes the configuration, and a static
    route committed after that reaches zebra's RIB."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    seed(r1)
    bgpd, zebra, staticd = (daemon(r1, name) for name in ("bgpd", "zebra", "staticd"))
    offset = log_offset(r1, "bgpd")
    prefix = "198.51.100.0/24"
    route = "ip route %s 192.0.2.254" % prefix
    try:
        kill(r1, "mgmtd")
        why = "wait_gone: bgpd still runs 10 s after mgmtd ended"
        assert wait_gone(bgpd) is None, why
        assert wait_records(r1, "bgpd", offset, (LOST, STATUS_75), 1) is None
        for proc in (zebra, staticd):
            assert proc.running(), "%s ended with mgmtd" % proc
        start(r1, ["mgmtd", "bgpd"])
        assert pid_of(r1, "bgpd") not in (None, bgpd.pid)
        assert wait_local_as(r1, 65001) is None
        assert pid_of(r1, "zebra") == zebra.pid
        assert pid_of(r1, "staticd") == staticd.pid
        config(r1, "configure terminal\n%s\n" % route)
        assert wait_static(r1, prefix, True) is None
        config(r1, "configure terminal\nno %s\n" % route)
        assert wait_static(r1, prefix, False) is None
        all_run(r1)
    finally:
        restore(r1)


def as_path_list(name, action, regex):
    "An AS path list of the policy module, with one entry."
    entry = {"sequence": 5, "action": action, "regex": regex}
    return {"name": name, "entry": [entry]}


# A list A, a list B and an alias of the policy module; the instance with
# default-local-preference written explicitly with its YANG default value.
LIST_A = as_path_list("A", "permit", "^65010_")
LIST_B = as_path_list("B", "deny", "^65020_")
ALIAS = {"global-admin": 65001, "local-admin": 100, "alias": "CUST"}
INSTANCE = {"autonomous-system": 65001, "default-local-preference": 100}
FULL = {
    BASE_KEY: INSTANCE,
    POLICY_MODULE: {"as-path-list": [LIST_A, LIST_B], "community-alias": [ALIAS]},
}
FULL_LINES = [
    "bgp as-path access-list A seq 5 permit ^65010_",
    "bgp as-path access-list B seq 5 deny ^65020_",
    "bgp community alias 65001:100 CUST",
]


@pytest.mark.parametrize(
    "deletions,want",
    [
        pytest.param(
            [POLICY + "/as-path-list[name='A']"],
            {
                BASE_KEY: INSTANCE,
                POLICY_MODULE: {"as-path-list": [LIST_B], "community-alias": [ALIAS]},
            },
            id="without-list-A",
        ),
        pytest.param([BGP, POLICY], {}, id="without-all"),
    ],
)
def test_deletions_while_bgpd_is_away_reach_the_new_bgpd(tgen, deletions, want):
    """mgmtd ends, loads its saved configuration again, and deletions are
    committed while no bgpd runs. The new bgpd holds what mgmtd holds:
    the snapshot carries the deletions."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    seed(r1)
    try:
        edit_ok(r1, "merge", BGP, {BGP_MODULE: INSTANCE})
        edit_ok(r1, "merge", POLICY, {POLICY_MODULE: FULL[POLICY_MODULE]})
        assert wait_state(r1, FULL_LINES) is None
        assert "[OK]" in r1.vtysh_cmd("write memory")
        bgpd = daemon(r1, "bgpd")
        kill(r1, "mgmtd")
        why = "wait_gone: bgpd still runs 10 s after mgmtd ended"
        assert wait_gone(bgpd) is None, why
        start(r1, ["mgmtd"])
        assert mgmtd_trees(r1) == pruned(FULL), "frr.conf did not bring it all"
        for xpath in deletions:
            edit_ok(r1, "delete", xpath)
        # mgmtd's record of the end of bgpd's initial configuration
        # (mgmtd/mgmt_be_adapter.c, mgmt_be_adapter_send_cfg_init_done())
        r1.vtysh_cmd("debug mgmt backend", daemon="mgmtd")
        offset = log_offset(r1, "mgmtd")
        start(r1, ["bgpd"], replay_config=False)
        assert wait_backend(r1, "bgpd") is None
        init_done = ("initial config of adapter bgpd complete",)
        assert wait_record(r1, "mgmtd", offset, init_done) is None
        r1.vtysh_cmd("no debug mgmt backend", daemon="mgmtd")
        assert wait_bgpd_trees(r1, want) is None
        assert mgmtd_trees(r1) == pruned(want)
        if want:
            assert wait_local_as(r1, 65001) is None
        else:
            assert local_as(r1) is None
            aliases = [x for x in state_lines(r1) if x.startswith("bgp community")]
            assert aliases == [], aliases
            # An empty initial configuration shows as nothing: an ordinary
            # commit after it reaches bgpd, and bgpd holds that alone.
            edit_ok(r1, "merge", BGP, {BGP_MODULE: {"autonomous-system": 65001}})
            only_as = {BASE_KEY: {"autonomous-system": 65001}}
            assert wait_bgpd_trees(r1, only_as) is None
            assert mgmtd_trees(r1) == pruned(only_as)
            assert wait_local_as(r1, 65001) is None
        seed(r1)
        all_run(r1)
    finally:
        restore(r1)


def test_a_refused_snapshot_ends_bgpd_once(tgen):
    """A configuration bgpd refuses at its start (-n and a RIB install
    written true): mgmtd logs the refusal once, bgpd ends with status 75
    once. The repair: correct mgmtd's running, start bgpd, save."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    leaf = TOP + "/all-instances/install-routes-in-rib"
    install = {"install-routes-in-rib": True}
    done = False
    try:
        kill(r2, "bgpd")
        assert wait_backend(r2, "bgpd", connected=False) is None
        edits_ok(
            r2,
            [
                ("merge", BGP, {BGP_MODULE: {"autonomous-system": 65003}}),
                ("merge", TOP, {BGP_MODULE: {"all-instances": install}}),
            ],
        )
        mgmtd_offset = log_offset(r2, "mgmtd")
        bgpd_offset = log_offset(r2, "bgpd")
        # bgpd takes its snapshot after the harness saw it start
        with backend_init_held(r2):
            start(r2, ["bgpd"], replay_config=False)
            bgpd = daemon(r2, "bgpd")
        why = "wait_gone: bgpd still runs 10 s after mgmtd refused its snapshot"
        assert wait_gone(bgpd) is None, why
        words = ("CFG_REQ to 'bgpd' failed", "-n/--no_kernel")
        assert wait_records(r2, "mgmtd", mgmtd_offset, words, 1) is None
        assert wait_records(r2, "bgpd", bgpd_offset, (LOST, STATUS_75), 1) is None
        edit_ok(r2, "delete", leaf)
        start(r2, ["bgpd"], replay_config=False)
        assert wait_local_as(r2, 65003) is None
        assert "bgp no-rib" in state_lines(r2), state_lines(r2)
        assert "[OK]" in r2.vtysh_cmd("write memory")
        all_run(r2)
        done = True
    finally:
        if not done:
            kill(r2, "bgpd")
            edit_ok(r2, "remove", leaf)
        restore(r2)


def test_the_exit_status_tells_a_loss_from_a_stop(tgen):
    """bgpd in the foreground: it exits 75 when mgmtd ends, 0 on SIGTERM."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    seed(r1)
    shells = []
    done = False
    try:
        kill(r1, "bgpd")
        assert wait_backend(r1, "bgpd", connected=False) is None
        rc = os.path.join(r1.gearlogdir, "bgpd-loss.rc")
        shells.append(foreground_bgpd(r1, rc))
        assert wait_daemon(r1, "bgpd") is None
        assert wait_local_as(r1, 65001) is None
        kill(r1, "mgmtd")
        why = "RC 75: bgpd did not exit with 75 within 10 s of mgmtd's end"
        assert wait_status(rc, 75) is None, why
        start(r1, ["mgmtd"])
        rc = os.path.join(r1.gearlogdir, "bgpd-stop.rc")
        shells.append(foreground_bgpd(r1, rc))
        assert wait_daemon(r1, "bgpd") is None
        assert wait_local_as(r1, 65001) is None
        assert daemon(r1, "bgpd").signal(signal.SIGTERM)
        assert wait_status(rc, 0) is None
        start(r1, ["bgpd"], replay_config=False)
        assert wait_local_as(r1, 65001) is None
        all_run(r1)
        done = True
    finally:
        if not done:
            kill(r1, "bgpd")
        for shell in shells:
            if wait_exited(shell) is not None:
                shell.kill()
        restore(r1)


def test_a_new_bgpd_takes_the_snapshot_before_any_commit(tgen):
    """A commit while the init of a new bgpd waits does not reach it: the
    snapshot comes first and carries the commit. The listener of the
    instance has the DSCP of the snapshot."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    dscp = {BGP_MODULE: {"all-instances": {"session-dscp": 40}}}
    registers = ("Backend daemon: bgpd registers",)
    retries = ("Unable to lock DS:running for init config of BE client 'bgpd'",)
    try:
        kill(r1, "bgpd")
        assert wait_backend(r1, "bgpd", connected=False) is None
        # the instance goes, the DSCP of all instances comes
        edits_ok(r1, [("remove", BGP, None), ("replace", TOP, dscp)])
        offset = log_offset(r1, "mgmtd")
        with backend_init_held(r1):
            start(r1, ["bgpd"], replay_config=False)
            assert wait_record(r1, "mgmtd", offset, registers) is None
            assert wait_record(r1, "mgmtd", offset, retries) is None
            edit_ok(r1, "merge", BGP, {BGP_MODULE: {"autonomous-system": 65001}})
            got = local_as(r1)
            why = "local_as None: bgpd took AS %s before its snapshot" % got
            assert got is None, why
        assert wait_local_as(r1, 65001) is None
        why = "listen TOS: the listener does not have the DSCP of the snapshot"
        assert wait_listen_tos(r1, 40 << 2) is None, why
        edit_ok(r1, "remove", TOP + "/all-instances/session-dscp")
        all_run(r1)
    finally:
        restore(r1)


# r1's frr.conf for the single daemon load: a text part with a precision other than
# the topology's 6, and a YANG section
SPLIT_TEXT = """log timestamp precision 5
!
interface r1-eth0
 ip address 192.0.2.1/24
exit
!
"""
SPLIT_BGP = {"autonomous-system": 65001, "default-local-preference": 222}
SENTINEL = "sentinel, not a section\n"


def test_a_single_daemon_load_leaves_the_section_to_mgmtd(tgen):
    """vtysh -b -d bgpd, as the service script runs it for one daemon,
    loads the text part into bgpd and leaves the YANG section and its
    sidecar alone. vtysh -b -d mgmtd still loads the section."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    l3vpn = {"name": "default", BGP_MODULE: SPLIT_BGP}
    section = json.dumps({SERVICES_MODULE: {"l3vpn": [l3vpn]}}) + "\n"
    write_file(r1, CONF, SPLIT_TEXT + "yang-config json\n" + section)
    write_file(r1, REJECTED, SENTINEL)
    status, out = vtysh_status(r1, "-b -d bgpd")
    why = "exit status: vtysh -b -d bgpd exited %s\n%s" % (status, out)
    assert status == 0, why
    kept = r1.cmd_raises("cat " + REJECTED)
    why = "sidecar: vtysh -b -d bgpd wrote %r into it" % kept
    assert kept == SENTINEL, why
    shown = r1.vtysh_cmd("show logging", daemon="bgpd")
    assert "Timestamp precision: 5" in shown.splitlines(), shown
    status, out = vtysh_status(r1, "-b -d mgmtd")
    assert status == 0, "vtysh -b -d mgmtd exited %s\n%s" % (status, out)
    assert mgmtd_trees(r1).get(BASE_KEY) == SPLIT_BGP
    all_run(r1)


def test_a_classic_bgpd_outlives_mgmtd(tgen):
    "A classic bgpd is no backend of mgmtd: it keeps running without it."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r3 = tgen.gears["r3"]
    assert wait_local_as(r3, 65003) is None
    bgpd = daemon(r3, "bgpd")
    try:
        kill(r3, "mgmtd")
        assert bgpd.running(), "the classic bgpd ended with mgmtd"
        assert local_as(r3) == 65003
        start(r3, ["mgmtd"])
        assert wait_backend(r3, "zebra") is None
        assert bgpd.running(), "the classic bgpd ended with mgmtd"
        assert pid_of(r3, "bgpd") == bgpd.pid
        assert wait_local_as(r3, 65003) is None
        all_run(r3)
    finally:
        restore(r3)
