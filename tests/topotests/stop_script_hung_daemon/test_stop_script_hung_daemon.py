#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Daemons of r1 hang, and the scripts that run FRR on a router stop them:
tools/frrinit.sh.in all of them, and tools/watchfrr.sh.in the one that watchfrr
has given up. A daemon that hangs is one that got SIGSTOP. It is killed 30 s
behind the signal that was to end it, but for zebra, which has 120 s. One that
goes on in time ends by itself.
"""

import contextlib
import os
import signal
import threading
import time

import pytest
from lib.topogen import Topogen
from lib.topolog import logger
from lib.topotest import expect_within

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.ospfd]

CWD = os.path.dirname(os.path.realpath(__file__))
DAEMONS = ("mgmtd", "zebra", "staticd", "bgpd", "ospfd")
KILLED = "%s, pid %d, still ran 30 s behind SIGINT, SIGKILL is sent"
# what systemd gives a stop (configure.ac, TIMEOUT_MIN), in seconds
SYSTEMD = 120


@pytest.fixture(scope="module")
def tgen(request):
    "r1 runs as frrinit.sh starts it, watchfrr included."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    logs = os.path.join(r1.net.logdir, r1.name)
    text = "bgpd=yes\nospfd=yes\n"
    # it gives a daemon up that does not answer for 5 s, also one that it has restarted just now
    text += 'watchfrr_options="--interval 1 --timeout 5 --min-restart-interval 1"\n'
    for daemon in DAEMONS:
        text += '%s_options="--log file:%s/%s.log --log-level debug"\n' % (
            daemon,
            logs,
            daemon,
        )
    r1.cmd_raises("cat > /etc/frr/daemons", stdin=text)
    yield tgen
    tgen.stop_topology()


def init(router, command):
    """What frrinit.sh says, its status and how long it took. Not into a pipe: the daemons
    keep it open."""
    began = time.monotonic()
    status, _, _ = router.net.cmd_status(
        "%s/frrinit.sh %s > /etc/frr/init.out 2>&1" % (router.net.daemondir, command),
        warn=False,
    )
    took = time.monotonic() - began
    said = router.cmd_raises("cat /etc/frr/init.out")
    logger.info(
        "frrinit.sh %s: status %d after %.1f s: %s", command, status, took, said
    )
    return said, status, took


def running(router):
    "The daemons that run and watchfrr, by name."
    return dict(router.net.listDaemons())


def all_run(router):
    "Each daemon runs and answers."
    return sorted(running(router)) == sorted(DAEMONS + ("watchfrr",)) and all(
        router.net.cmd_status("vtysh -d %s -c 'show version'" % daemon, warn=False)[0]
        == 0
        for daemon in DAEMONS
    )


@pytest.fixture
def r1(tgen):
    r1 = tgen.gears["r1"]
    if "watchfrr" not in running(r1):
        _, status, _ = init(r1, "restart")
        assert status == 0
    expect_within(lambda: all_run(r1), True, 60, "FRR runs")
    # what the test before has ended runs again
    r1.net.killed_by_test.difference_update(DAEMONS)
    return r1


def nothing_runs(router):
    "All have ended, as the test wanted it."
    assert not running(router)
    router.net.daemonsEndedByTest(DAEMONS)


@contextlib.contextmanager
def hung(router, *names):
    """The processes of the daemons, which do nothing from now on. What the test leaves of them
    is killed: all that asks the daemons of r1 would wait for an answer for ever."""
    daemons = running(router)
    held = [daemons[name] for name in names]
    try:
        for process in held:
            assert process.signal(signal.SIGSTOP)
        yield held
    finally:
        for process in held:
            process.signal(signal.SIGKILL)
            process.wait(10)


def goes_on(process, seconds):
    "It hangs for so long."
    timer = threading.Timer(seconds, process.signal, [signal.SIGCONT])
    timer.start()
    return timer


@pytest.mark.parametrize("core", [False, True], ids=["plain", "collect-core"])
def test_watchfrr_starts_a_new_one(r1, core):
    """bgpd hangs, and r1 has a new one without anybody's help. The other daemons go on.
    collect-core: watchfrr has bgpd get SIGABRT, and that does not end it either."""
    if core:
        r1.cmd_raises("sed -i 's/--interval 1/--collect-core &/' /etc/frr/daemons")
        try:
            _, status, _ = init(r1, "restart")
        finally:
            r1.cmd_raises("sed -i 's/--collect-core //' /etc/frr/daemons")
        assert status == 0
        expect_within(lambda: all_run(r1), True, 60, "FRR runs")
        assert "--collect-core" in r1.cmd_raises(
            "tr '\\0' ' ' < /proc/$(cat /var/run/frr/watchfrr.pid)/cmdline"
        )
    before = {name: one.pid for name, one in running(r1).items()}
    with hung(r1, "bgpd") as (bgpd,):
        expect_within(
            lambda: not bgpd.running() and all_run(r1), True, 70, "r1 has another bgpd"
        )
        after = {name: one.pid for name, one in running(r1).items()}
    assert [name for name in before if after[name] != before[name]] == ["bgpd"]


@pytest.mark.parametrize(
    "names, least, most",
    [
        (("bgpd",), 30, 50),
        (("bgpd", "ospfd", "staticd"), 30, 50),
        # it is stopped in front of the others
        (("watchfrr", "bgpd", "ospfd"), 60, 90),
    ],
    ids=["one", "three", "watchfrr-too"],
)
def test_the_stop_of_all(r1, names, least, most):
    "It ends all daemons, before systemd would end it."
    all_of_them = running(r1)
    with hung(r1, *names):
        said, status, took = init(r1, "stop")
        for name in all_of_them:
            assert (KILLED % (name, all_of_them[name].pid) in said) == (name in names)
        nothing_runs(r1)
    assert status == 0
    assert least <= took < most < SYSTEMD


def test_a_daemon_that_goes_on_in_time(r1):
    "bgpd has 25 s for its end, and nobody cuts it short."
    with hung(r1, "bgpd") as (bgpd,):
        timer = goes_on(bgpd, 25)
        said, status, took = init(r1, "stop")
        timer.join()
    assert "SIGKILL" not in said
    assert "Stopped bgpd" in said
    nothing_runs(r1)
    assert status == 0
    assert 20 < took < 45


def test_zebra_goes_on(r1):
    "zebra has longer than the others."
    with hung(r1, "zebra") as (zebra,):
        timer = goes_on(zebra, 60)
        said, status, took = init(r1, "stop")
        timer.join()
    assert "SIGKILL" not in said and "killing" not in said
    assert "Stopped zebra" in said
    nothing_runs(r1)
    assert status == 0
    assert 55 < took < 80


def test_zebra_hangs(r1):
    "Nobody kills it. The script gives up after 120 s."
    with hung(r1, "zebra") as (zebra,):
        said, status, took = init(r1, "stop")
        assert "SIGKILL" not in said and "killing" not in said
        assert "Failed to stop zebra, pid %d still running" % zebra.pid in said
        assert list(running(r1)) == ["zebra"]
        assert status == 1
        assert took >= 120
        zebra.signal(signal.SIGCONT)
        assert zebra.wait(30), "zebra has its signal still, and ends"
    nothing_runs(r1)
