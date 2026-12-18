#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Every way a load of r1's bgpd ends, and the hold of its neighbours with it
(hold_lib.py). Each test stops r1's bgpd and starts it alone, and mgmtd
holds the new bgpd's first configuration (backend_init_held()) until the
test's loader waits for it. That configuration then arrives during the
load: the neighbours are held, and released together where the load ends:

- `vtysh -b -d bgpd`, as the service script loads a daemon it started;
- `vtysh -d bgpd -f` of a file with no line for bgpd: the marks of the load
  come all the same;
- the loader is killed while it waits for the first configuration, or in
  the middle of the load: its session closes, the load ends with it;
- the wait for the first configuration runs out (60 s), the loader goes on
  and the first configuration arrives in the middle of the load: the end
  mark ends the hold.
"""

import os
import subprocess
import sys

import pytest
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from hold_lib import (
    ACK,
    AWAIT,
    END,
    GAVE_UP,
    CONFIGURE,
    START,
    WAITING,
    Loader,
    events,
    released_together,
    restarted_held,
    restore,
    start,
    wait_ack,
    wait_held,
    wait_record,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NO_BGPD_LINES = "/etc/frr/no-bgpd-lines.conf"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def nothing_released(router, offset):
    got = [p for e, p in events(router, offset) if e in ("released", "established")]
    assert not got, "released or up while the load runs: %s" % got


def run_load(router, args):
    "Run vtysh args in router while bgpd's first configuration is held."
    with restarted_held(router) as offset:
        load = router.net.popen(
            ["vtysh"] + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            assert wait_record(router, offset, WAITING) is None
        except AssertionError:
            load.kill()
            load.wait()
            raise
    out, _ = load.communicate(timeout=120)
    assert load.returncode == 0, "vtysh %s exited %s\n%s" % (args, load.returncode, out)
    return offset


def test_vtysh_b_of_bgpd(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    try:
        offset = run_load(r1, ["-b", "-d", "bgpd"])
        released_together(r1, offset)
    finally:
        restore(r1)


def test_file_without_a_line_for_bgpd(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    write_daemon_file(r1, NO_BGPD_LINES, "! no line of this file is for bgpd\n")
    try:
        offset = run_load(r1, ["-d", "bgpd", "-f", NO_BGPD_LINES])
        released_together(r1, offset)
    finally:
        restore(r1)


def test_loader_killed_while_it_waits(tgen):
    """bgpd notices the end of the loader when the wait ends, at the
    arrival of the first configuration."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    loader = None
    try:
        with restarted_held(r1) as offset:
            loader = Loader(r1)
            loader.send(AWAIT)
            assert wait_record(r1, offset, WAITING) is None
            loader.kill()
        released_together(r1, offset)
    finally:
        if loader:
            loader.stop()
        restore(r1)


def test_loader_killed_in_the_load(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    loader = None
    try:
        with restarted_held(r1) as offset:
            loader = Loader(r1)
            loader.send(AWAIT)
            assert wait_record(r1, offset, WAITING) is None
        assert wait_held(r1) is None
        loader.send(CONFIGURE, START, ACK)
        assert wait_ack(r1) is None
        nothing_released(r1, offset)
        loader.kill()
        released_together(r1, offset)
    finally:
        if loader:
            loader.stop()
        restore(r1)


def test_wait_runs_out(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    loader = None
    try:
        with restarted_held(r1) as offset:
            loader = Loader(r1)
            loader.send(AWAIT)
            assert wait_record(r1, offset, WAITING) is None
            assert wait_record(r1, offset, GAVE_UP, retry_timeout=90) is None
            loader.send(CONFIGURE, START, ACK)
            assert wait_ack(r1) is None
        assert wait_held(r1) is None
        nothing_released(r1, offset)
        loader.send(END, "end")
        released_together(r1, offset)
        loader.finish()
    finally:
        if loader:
            loader.stop()
        restore(r1)
