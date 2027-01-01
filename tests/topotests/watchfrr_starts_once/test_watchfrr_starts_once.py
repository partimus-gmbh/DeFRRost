#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
watchfrr starts all daemons of r1 with one command. A daemon that takes its time is not up when
zebra is, and the same command is still at work on it: it is started once, and so are the daemons
behind it. One that this command could not start is started by a command of its own.
"""

import os

import pytest
from lib.topogen import Topogen
from lib.topotest import expect_within

pytestmark = [pytest.mark.mgmtd, pytest.mark.ospfd]

CWD = os.path.dirname(os.path.realpath(__file__))

# in the order in which they are started
DAEMONS = ("mgmtd", "zebra", "ospfd", "staticd")
QUICK = "--interval 1 --timeout 5 --min-restart-interval 1"

SLOW = """#!/bin/sh
sleep %d
exec "$@"
"""

FAILS_ONCE = """#!/bin/sh
mkdir /etc/frr/has-failed && exit 1
exec "$@"
"""


@pytest.fixture(scope="module")
def r1(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=DAEMONS)
    tgen.start_router()
    r1.cmd_raises("echo ospfd=yes > /etc/frr/daemons")
    stop(r1)
    yield r1
    tgen.stop_topology()


def log_of(router, daemon):
    return os.path.join(router.net.logdir, router.name, "%s-started.log" % daemon)


def init(router, command):
    "Not into a pipe: the daemons keep it open."
    status, _, _ = router.net.cmd_status(
        "%s/frrinit.sh %s > /etc/frr/init.out 2>&1" % (router.net.daemondir, command),
        warn=False,
    )
    assert status == 0, router.cmd_raises("cat /etc/frr/init.out")


def start(router, options, ospfd_wrap):
    "All that frrinit.sh starts, ospfd through a script."
    router.cmd_raises("cat > /etc/frr/ospfd-wrap", stdin=ospfd_wrap)
    router.cmd_raises("chmod 755 /etc/frr/ospfd-wrap; rm -rf /etc/frr/has-failed")
    text = "ospfd=yes\nospfd_wrap=/etc/frr/ospfd-wrap\n"
    text += 'watchfrr_options="%s"\n' % options
    for daemon in DAEMONS:
        text += '%s_options="--log file:%s --log-level debug"\n' % (
            daemon,
            log_of(router, daemon),
        )
        router.cmd_raises("rm -f %s" % log_of(router, daemon))
    router.cmd_raises("cat > /etc/frr/daemons", stdin=text)
    init(router, "start")


def stop(router):
    init(router, "stop")
    router.net.daemonsEndedByTest(DAEMONS)


def at_rest(router):
    "No command of watchfrr is at work, and each daemon answers."
    status, said, _ = router.net.cmd_status(
        "vtysh -d watchfrr -c 'show watchfrr'", warn=False
    )
    return (
        status == 0
        and said.count(" Up\n") == len(DAEMONS)
        and "restart running, pid" not in said
    )


def starts(router):
    "How often each daemon has been started."
    found = {}
    for daemon in DAEMONS:
        with open(log_of(router, daemon), encoding="utf-8", errors="replace") as lines:
            found[daemon] = sum(
                " %s " % daemon in l and " starting: " in l for l in lines
            )
    return found


@pytest.mark.parametrize(
    "options, takes",
    # it looks each second, and each 5 s
    [(QUICK, 4), ("", 12)],
    ids=["quick", "default"],
)
def test_a_slow_daemon(r1, options, takes):
    start(r1, options, SLOW % takes)
    try:
        expect_within(lambda: at_rest(r1), True, 60, "r1 has all daemons")
        assert starts(r1) == {daemon: 1 for daemon in DAEMONS}
    finally:
        stop(r1)


def test_a_daemon_that_was_not_started(r1):
    start(r1, QUICK, FAILS_ONCE)
    try:
        expect_within(lambda: at_rest(r1), True, 60, "r1 has all daemons")
        r1.cmd_raises("test -d /etc/frr/has-failed")
        assert starts(r1) == {daemon: 1 for daemon in DAEMONS}
    finally:
        stop(r1)
