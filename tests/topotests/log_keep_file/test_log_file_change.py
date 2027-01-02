# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Changes of a file log target do what they report.

A target that keeps its file after a change of the format or the level
shares the open file of the target before (lib/zlog_targets.c,
zlog_file_fd()). The descriptor it writes to is close-on-exec, as the one
the open by name made: a child the daemon executes must not inherit it.

A new name of a per-daemon log file (log daemon NAME file FILE) moves the
daemon's file target to it (lib/log_nb.c).
"""
import os

import pytest
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

DAEMONS = ["mgmtd", "zebra", "staticd"]
# the flags line of /proc/PID/fdinfo/FD is octal, O_CLOEXEC on Linux
O_CLOEXEC = 0o2000000


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {"s1": ("r1",)}

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()
    tgen.routers()["r1"].load_frr_config()

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def daemon_pid(router, name):
    for found, proc in router.net.listDaemons():
        if found == name:
            return proc.pid
    return None


def fds_of_file(pid, path):
    """The descriptors of process pid open on the file at path, each with
    the flags of its fdinfo."""
    want = os.stat(path)
    found = {}
    fddir = "/proc/%d/fd" % pid
    for name in os.listdir(fddir):
        try:
            got = os.stat(os.path.join(fddir, name))
            with open("/proc/%d/fdinfo/%s" % (pid, name)) as info:
                text = info.read()
        except FileNotFoundError:
            continue
        if (got.st_dev, got.st_ino) != (want.st_dev, want.st_ino):
            continue
        for line in text.splitlines():
            if line.startswith("flags:"):
                found[int(name)] = int(line.split()[1], 8)
    return found


def check_cloexec(router, rundir, when):
    for daemon in DAEMONS:
        pid = daemon_pid(router, daemon)
        assert pid, "%s does not run" % daemon
        fds = fds_of_file(pid, rundir / ("%s.log" % daemon))
        assert fds, "%s has no descriptor on its log file %s" % (daemon, when)
        inherited = sorted(fd for fd, flags in fds.items() if not flags & O_CLOEXEC)
        why = "%s: descriptors %s on its log file are not close-on-exec %s" % (
            daemon,
            inherited,
            when,
        )
        assert not inherited, why


@pytest.mark.parametrize(
    "command",
    ["log timestamp precision 3", "log record-priority", "no log record-priority"],
)
def test_kept_log_file_is_close_on_exec(tgen, command):
    """After a change of the format of the file logs every descriptor of a
    daemon on its log file is close-on-exec."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.net.hosts["r1"]
    check_cloexec(tgen.gears["r1"], r1.rundir, "after the start")
    r1.cmd_raises("vtysh -c 'configure terminal' -c '%s'" % command)
    check_cloexec(tgen.gears["r1"], r1.rundir, "after %r" % command)


@retry(retry_timeout=30, retry_sleep=0.1, expected=False)
def logged_by(path, proto, text):
    "The file at path has the record text of the daemon proto (lib/zlog.c)."
    with open(path, "rb") as fh:
        lines = fh.read().decode("utf-8", "replace").splitlines()
    for line in lines:
        if line.endswith(" %s: %s" % (proto, text)):
            return line
    assert False, "%s has no record %r of %s" % (path, text, proto)


def test_daemon_file_new_name(tgen):
    """log daemon staticd file A, then the same with B: staticd's records
    go to B."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.net.hosts["r1"]
    first = r1.rundir / "staticd-first.log"
    second = r1.rundir / "staticd-second.log"
    tag = os.getpid()

    r1.cmd_raises(
        "vtysh -c 'configure terminal' -c 'log daemon staticd file %s'" % first
    )
    r1.cmd_raises("vtysh -c 'send log DAEMON-FILE-FIRST-%d'" % tag)
    assert logged_by(first, "STATIC", "DAEMON-FILE-FIRST-%d" % tag)

    out = r1.cmd_raises(
        "vtysh -c 'configure terminal' -c 'log daemon staticd file %s'" % second
    )
    assert "Can't open log file" not in out, out
    r1.cmd_raises("vtysh -c 'send log DAEMON-FILE-SECOND-%d'" % tag)
    assert logged_by(second, "STATIC", "DAEMON-FILE-SECOND-%d" % tag)
