# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A daemon keeps its file log when the file cannot be opened again.

The daemons open their log files (--log file:DAEMON.log) as root at the
start and run as frr after. Here frr is locked out of r1's directory, which
holds the log files, after the start: a change of the log format must keep
the files the daemons have open, and a new file that cannot be opened must
leave the old one working and say why.
"""
import contextlib
import os
import re

import pytest
from lib import system_config
from lib.mgmt_edit import vtysh_lines
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

# mgmtd applies the logging configuration itself and sends it to the others
DAEMONS = ["mgmtd", "zebra", "staticd"]
# the name each daemon gives its records (lib/zlog.c, zlog_init())
PROTO = {"mgmtd": "MGMTD", "zebra": "ZEBRA", "staticd": "STATIC"}
# a timestamp of the file log with 6 digits after the second (lib/zlog.c)
PRECISION_6 = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{6} ")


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


@contextlib.contextmanager
def frr_locked_out(rundir):
    "rundir, which frr cannot enter meanwhile: its mode is 0, root passes."
    mode = os.stat(rundir).st_mode & 0o7777
    os.chmod(rundir, 0)
    try:
        yield
    finally:
        os.chmod(rundir, mode)


def sizes(rundir, names):
    return {name: os.path.getsize(rundir / name) for name in names}


@retry(retry_timeout=30, retry_sleep=0.1, expected=False)
def logged(path, offset, text):
    "The line of the file at path written after offset that has text."
    with open(path, "rb") as fh:
        fh.seek(offset)
        new = fh.read().decode("utf-8", "replace")
    for line in new.splitlines():
        if text in line:
            return line
    assert False, "%s is not in %s after byte %d" % (text, path, offset)


@retry(retry_timeout=30, retry_sleep=0.1, expected=False)
def logged_by_each(path, offset, text):
    """The record text of each daemon in the file at path after offset: a
    record of the message itself (PROTO: text), not the echo of the command
    that sent it."""
    with open(path, "rb") as fh:
        fh.seek(offset)
        lines = fh.read().decode("utf-8", "replace").splitlines()
    missing = [
        daemon
        for daemon, proto in PROTO.items()
        if not any(line.endswith(" %s: %s" % (proto, text)) for line in lines)
    ]
    assert not missing, "%s has no record %s of %s after byte %d" % (
        path,
        text,
        missing,
        offset,
    )
    return lines


def send_log(r1, rundir, names, text):
    "Send text to the daemons' logs, return the line of each file of names."
    before = sizes(rundir, names)
    r1.cmd_raises("vtysh -c 'send log %s'" % text)
    return {name: logged(rundir / name, before[name], text) for name in names}


def test_format_change_keeps_file(tgen):
    """A change of the timestamp precision keeps the open log files: the
    daemons log on to them, with the new precision."""
    r1 = tgen.net.hosts["r1"]
    logs = ["%s.log" % daemon for daemon in DAEMONS]

    with frr_locked_out(r1.rundir):
        out = system_config.commit(
            tgen.gears["r1"], [system_config.logging("timestamp-precision", 6)]
        )
        assert "Can't open log file" not in out, out

        lines = send_log(r1, r1.rundir, logs, "KEEP-FILE-PRECISION-%d" % os.getpid())
        for name, line in lines.items():
            assert PRECISION_6.match(line), (name, line)


def test_failed_new_file_keeps_old(tgen):
    """A log file that cannot be opened leaves the configured one working,
    the answer of the commit says why, and so does a line in the log that
    still works."""
    r1 = tgen.net.hosts["r1"]
    logs = ["%s.log" % daemon for daemon in DAEMONS]
    common = r1.rundir / "frr.log"
    other = r1.rundir / "other.log"

    gear = tgen.gears["r1"]
    system_config.commit(gear, system_config.destination("file", path=str(common)))
    text = "KEEP-FILE-OPENED-%d" % os.getpid()
    offset = sizes(r1.rundir, ["frr.log"])["frr.log"]
    send_log(r1, r1.rundir, ["frr.log"], text)
    assert logged_by_each(common, offset, text)

    with frr_locked_out(r1.rundir):
        before = sizes(r1.rundir, logs)
        lines = system_config.destination("file", path=str(other))
        session = ["/!md-cli", "edit-config exclusive"] + lines
        _, out = vtysh_lines(gear, session + ["commit", "exit all", "quit-config"])
        assert "Can't open log file %s" % other in out, out
        for name in logs:
            text = "Can't open log file %s" % other
            assert logged(r1.rundir / name, before[name], text)

        text = "KEEP-FILE-OLD-%d" % os.getpid()
        offset = sizes(r1.rundir, ["frr.log"])["frr.log"]
        send_log(r1, r1.rundir, ["frr.log"] + logs, text)
        assert logged_by_each(common, offset, text)
    assert not other.exists()
