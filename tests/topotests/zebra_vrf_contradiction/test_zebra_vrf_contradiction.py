#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A VRF add of zebra that gives a name a daemon knows another number, or a
number it knows another name. The daemon's state for that VRF is another
VRF's then: a daemon that keeps state per VRF writes one line and ends, and a
new one takes zebra's VRFs as they are.

Every test starts from the same state and is its own history of the kernel's
VRF devices: with zebra away, with zebra running, and those that contradict
nothing. contradiction_common.py describes the routers.
"""

import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from contradiction_common import (
    BLUE,
    RED,
    STATIC_BLUE,
    STATIC_GREEN,
    STATIC_RED,
    STAYING,
    build,
    check_routes,
    expect,
    fresh,
    start_again,
    vrf_device,
    zebra_away,
    zebra_back,
)
from lib.topotest import daemon_asan_options
from lib.vrf_contradiction import (
    ENDING,
    check_not_running,
    crash_files,
    each_ends_once,
    lines_since,
    log_path,
    log_sizes,
    pids,
    vrf_rename,
)

pytestmark = [pytest.mark.mgmtd]

DAEMONS = ENDING + STAYING

# what zebra calls the main sessions of ENDING, pim6d is a pim as well
SESSIONS = {
    "bgp": 1,
    "static": 1,
    "ospf": 1,
    "ospf6": 1,
    "isis": 1,
    "pim": 2,
    "pbr": 1,
    "bfd": 1,
    "vrrp": 1,
    "sharp": 1,
}


@pytest.fixture(scope="module")
def tgen(request):
    "The topology, r1 with every client of zebra."
    tgen = build(request.module.__name__, DAEMONS)
    expect(check_routes, tgen.gears["r1"], {10: RED, 20: BLUE})
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def r1(tgen):
    "r1 as it started."
    r1 = tgen.gears["r1"]
    fresh(r1, DAEMONS)
    return r1


def contradicted(r1, vrf, change, wanted):
    """change(r1) makes zebra announce vrf with a number or a name the daemons
    know otherwise. Those with state per VRF end and leave no route, the others
    go on, and new ones have the routes wanted."""
    sizes = log_sizes(r1, DAEMONS)
    before = pids(r1)
    change(r1)
    each_ends_once(r1, ENDING, sizes, vrf)
    expect(check_routes, r1, {})
    after = pids(r1)
    for daemon in STAYING:
        assert after.get(daemon) == before[daemon], daemon
        assert lines_since(r1, daemon, sizes) == [(vrf, "goes on")], daemon
    start_again(r1, ENDING, wanted)


def test_renamed_while_zebra_was_away(r1):
    "The device of RED has another name when zebra is back."

    def change(r1):
        zebra_away(r1)
        vrf_rename(r1, "RED", "PINK")
        zebra_back(r1)

    contradicted(r1, "PINK", change, {20: BLUE})


def test_made_again_while_zebra_was_away(r1):
    "RED is a new device with another table when zebra is back."

    def change(r1):
        zebra_away(r1)
        r1.cmd_raises("ip link del RED")
        vrf_device(r1, "RED", 11, "r1-eth0")
        zebra_back(r1)

    contradicted(r1, "RED", change, {11: RED, 20: BLUE})


def test_two_names_swapped_while_zebra_was_away(r1):
    """RED and BLUE have each other's device when zebra is back. The routes a
    tenant learned hang on its interface and its neighbor, the static ones
    follow the name."""

    def change(r1):
        zebra_away(r1)
        vrf_rename(r1, "RED", "SWAP")
        vrf_rename(r1, "BLUE", "RED")
        vrf_rename(r1, "SWAP", "BLUE")
        zebra_back(r1)

    sizes = log_sizes(r1, ENDING)
    change(r1)
    expect(check_not_running, r1, ENDING)
    for daemon in ENDING:
        # which of the two comes first is zebra's choice
        lines = lines_since(r1, daemon, sizes)
        assert len(lines) == 1 and lines[0] in (
            ("RED", "ends now"),
            ("BLUE", "ends now"),
        ), (daemon, lines)
    assert not crash_files(r1), crash_files(r1)
    r1.net.daemonsEndedByTest(ENDING)
    expect(check_routes, r1, {})
    start_again(
        r1,
        ENDING,
        {10: {STATIC_BLUE, "fd00:1:2::/64"}, 20: {STATIC_RED, "fd00:2:2::/64"}},
    )


def test_renamed_to_a_configured_name_while_zebra_was_away(r1):
    "RED's device has the name of GREEN, which is configured and has none."

    def change(r1):
        zebra_away(r1)
        vrf_rename(r1, "RED", "GREEN")
        zebra_back(r1)

    contradicted(r1, "GREEN", change, {10: {STATIC_GREEN}, 20: BLUE})


def test_a_new_device_of_a_renamed_ones_name(r1):
    """zebra runs all the time. It tells nobody of RED's new name, the daemons
    meet it when another device takes the old one."""
    sizes = log_sizes(r1, DAEMONS)
    before = pids(r1)
    vrf_rename(r1, "RED", "PINK")
    expect(check_vrf_id, r1, "PINK")
    assert pids(r1) == before
    for daemon in DAEMONS:
        assert lines_since(r1, daemon, sizes) == [], daemon

    contradicted(
        r1,
        "RED",
        lambda r1: vrf_device(r1, "RED", 11),
        {11: {STATIC_RED}, 20: BLUE},
    )


def check_vrf_id(r1, vrf, inactive=False):
    "zebra has the VRF vrf, active or not."
    out = r1.vtysh_cmd("show vrf json", isjson=True)
    if vrf not in out:
        return "no VRF %s: %s" % (vrf, out)
    if bool(out[vrf].get("active")) == inactive:
        return "VRF %s: %s" % (vrf, out[vrf])
    return None


def check_no_vrf(r1, vrf):
    out = r1.vtysh_cmd("show vrf json", isjson=True)
    return "VRF %s: %s" % (vrf, out[vrf]) if vrf in out else None


def test_a_vrf_zebra_held_down(r1):
    """DARK names RED's table, so zebra holds it down. A client that connects
    is told of it all the same, and hears that it goes: made again on a free
    table it contradicts nothing."""
    vrf_device(r1, "DARK", 10)
    expect(check_vrf_id, r1, "DARK", True)
    zebra_away(r1)
    zebra_back(r1)
    expect(check_routes, r1, {10: RED, 20: BLUE})
    before = pids(r1)
    sizes = log_sizes(r1, DAEMONS)
    r1.cmd_raises("ip link del DARK")
    expect(check_no_vrf, r1, "DARK")
    vrf_device(r1, "DARK", 30)
    expect(check_vrf_id, r1, "DARK", False)
    expect(check_routes, r1, {10: RED, 20: BLUE})
    assert pids(r1) == before
    for daemon in DAEMONS:
        assert lines_since(r1, daemon, sizes) == [], daemon
    r1.cmd_raises("ip link del DARK")
    expect(check_no_vrf, r1, "DARK")


def test_nothing_contradicts(r1):
    """zebra comes back to the same VRFs, to one more, to one less, and to one
    less that is made again after it: no line, and the same processes."""
    sizes = log_sizes(r1, DAEMONS)
    before = {d: pid for d, pid in pids(r1).items() if d in DAEMONS}

    def unmoved():
        after = pids(r1)
        assert {d: after.get(d) for d in DAEMONS} == before
        for daemon in DAEMONS:
            assert lines_since(r1, daemon, sizes) == [], daemon

    zebra_away(r1)
    zebra_back(r1)
    expect(check_routes, r1, {10: RED, 20: BLUE})
    unmoved()

    zebra_away(r1)
    vrf_device(r1, "GREEN", 30)
    zebra_back(r1)
    expect(check_routes, r1, {10: RED, 20: BLUE, 30: {STATIC_GREEN}})
    unmoved()

    zebra_away(r1)
    r1.cmd_raises("ip link del GREEN")
    zebra_back(r1)
    expect(check_routes, r1, {10: RED, 20: BLUE})
    unmoved()

    # zebra tells of the delete and of the add
    r1.cmd_raises("ip link del RED")
    expect(check_routes, r1, {20: BLUE})
    vrf_device(r1, "RED", 11, "r1-eth0")
    expect(check_routes, r1, {11: RED, 20: BLUE})
    unmoved()


def test_exit_status(r1):
    """The daemons as children of the test: each ends with status 75, whatever
    it is told to do at an exit."""
    r1.killDaemons(ENDING)
    children = {}
    for daemon in ENDING:
        options = "--model" if daemon == "bgpd" else ""
        children[daemon] = r1.popen(
            "exec env %s %s/%s %s --log file:%s --log-level debug"
            % (
                daemon_asan_options(r1.net.logdir, r1.name, daemon, False),
                r1.net.daemondir,
                daemon,
                options,
                log_path(r1, daemon),
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    expect(check_registered, r1, SESSIONS)
    vrf_rename(r1, "RED", "PINK")
    vrf_device(r1, "RED", 11)
    status = {d: child.wait(timeout=60) for d, child in children.items()}
    assert status == {d: 75 for d in ENDING}
    assert not crash_files(r1), crash_files(r1)
    r1.net.daemonsEndedByTest(ENDING)


def test_a_second_session_of_a_daemon(r1):
    """sharpd opens more sessions for its tests. Its main session alone keeps
    the VRFs: one line, one end."""
    config_out = r1.vtysh_cmd("sharp create session 7", raises=True)
    assert "%" not in config_out, config_out
    expect(check_registered, r1, {"sharp": 2})
    sizes = log_sizes(r1, DAEMONS)
    zebra_away(r1)
    vrf_rename(r1, "RED", "PINK")
    zebra_back(r1)
    each_ends_once(r1, ENDING, sizes, "PINK")
    start_again(r1, ENDING, {20: BLUE})


def test_watchfrr_starts_a_new_process(r1):
    "watchfrr sees the daemon end and runs its restart command once."
    node_dir = os.path.join(r1.net.logdir, r1.name)
    started = os.path.join(node_dir, "restarted")
    script = os.path.join(node_dir, "restart.sh")
    with open(script, "w", encoding="ascii") as out:
        out.write(
            '#!/bin/sh\necho "$1" >> %s\n'
            "exec env %s %s/$1 -d --log file:%s/$1.log --log-level debug\n"
            % (
                started,
                daemon_asan_options(r1.net.logdir, r1.name, "staticd", False),
                r1.net.daemondir,
                node_dir,
            )
        )
    watch = r1.popen(
        [
            "%s/watchfrr" % r1.net.daemondir,
            "--interval=1",
            "--min-restart-interval=1",
            "--restart=/bin/sh %s %%s" % script,
            "--pid-file=%s/watchfrr.pid" % node_dir,
            "--log=file:%s/watchfrr.log" % node_dir,
            "--log-level=debug",
            "zebra",
            "staticd",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        expect(check_watched, node_dir)
        assert not os.path.exists(started)
        before = pids(r1)["staticd"]
        sizes = log_sizes(r1, ENDING)
        vrf_rename(r1, "RED", "PINK")
        vrf_device(r1, "RED", 11)
        expect(check_new_process, r1, "staticd", before)
        expect(check_routes, r1, {11: {STATIC_RED}, 20: {STATIC_BLUE}})
        assert lines_since(r1, "staticd", sizes) == [("RED", "ends now")]
        with open(started, encoding="ascii") as names:
            assert names.read().split() == ["staticd"]
    finally:
        watch.terminate()
        watch.wait(timeout=30)
    others = [d for d in ENDING if d != "staticd"]
    expect(check_not_running, r1, others)
    r1.net.daemonsEndedByTest(others)


def check_watched(node_dir):
    "watchfrr has a connection to staticd."
    path = os.path.join(node_dir, "watchfrr.log")
    if not os.path.exists(path):
        return "no log of watchfrr"
    with open(path, encoding="utf-8") as log:
        return None if "staticd state -> up" in log.read() else "staticd not up"


def check_new_process(r1, daemon, before):
    pid = pids(r1).get(daemon)
    return None if pid not in (None, before) else "pid %s, was %s" % (pid, before)


def check_registered(r1, sessions):
    "zebra has read the hello of sessions, {protocol: number}."
    out = r1.vtysh_cmd("show zebra client json", isjson=True)
    found = {
        proto: len([c for c in clients if c["asynchronous"]])
        for proto, clients in out.items()
    }
    missing = {p: n for p, n in sessions.items() if found.get(p, 0) != n}
    return "sessions %s, not %s" % (found, missing) if missing else None


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
