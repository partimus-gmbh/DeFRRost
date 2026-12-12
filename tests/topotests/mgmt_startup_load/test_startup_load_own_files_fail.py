#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
No frr.conf: running is whole once mgmtd read and committed every file of
its own that exists. A file that exists and cannot be read, a line it
does not know and a YANG section it refuses leave running not whole:
zebra and staticd, which outlived mgmtd with the configuration of the
files before, keep it, not in sync. Files that read again bring them into
sync at the next start of mgmtd.

r1 runs mgmtd, zebra and staticd, mgmtd reads r1/mgmtd.conf. Each test
changes the files, restarts mgmtd alone and puts the files back.
"""

import os
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen, TopoRouter
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import (
    OWN_FILES,
    ROUTE,
    in_sync_ok,
    not_in_sync_ok,
    restart_mgmtd,
    route_ok,
    startup_config,
    wait_first_config,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

MGMTD_CONF = "/etc/frr/mgmtd.conf"
STATICD_CONF = "/etc/frr/staticd.conf"
P_OTHER = "10.1.3.0/24"
OTHER = "ip route %s Null0\n" % P_OTHER


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_config(TopoRouter.RD_ZEBRA, "")
    r1.load_config(TopoRouter.RD_STATIC, "")
    r1.load_config(TopoRouter.RD_MGMTD, os.path.join(CWD, "r1/mgmtd.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def has_route(router, prefix):
    return prefix in router.vtysh_cmd("show ip route %s json" % prefix, isjson=True)


def kept_ok(router):
    "zebra and staticd keep what they hold, not in sync."
    ok, why = topotest.run_and_expect(
        lambda: startup_config(router), OWN_FILES, count=40, wait=0.5
    )
    assert ok, why
    not_in_sync_ok(router)
    route_ok(router)
    assert not has_route(router, P_OTHER), "staticd took a part of the files"


def put_back(router):
    "The files as at the start: mgmtd reads them and all are in sync."
    router.cmd("rm -rf %s" % STATICD_CONF)
    with open(os.path.join(CWD, "r1/mgmtd.conf")) as conf:
        write_daemon_file(router, MGMTD_CONF, conf.read())
    restart_mgmtd(router)
    in_sync_ok(router)
    route_ok(router)


def test_own_files(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_first_config(r1, timeout=20)
    assert startup_config(r1) == OWN_FILES
    in_sync_ok(r1)
    route_ok(r1)


def test_unreadable_file(tgen):
    "staticd.conf exists and cannot be read: a directory."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    try:
        r1.cmd_raises("rm -f {0} && mkdir {0}".format(STATICD_CONF))
        write_daemon_file(r1, MGMTD_CONF, OTHER)
        restart_mgmtd(r1)
        kept_ok(r1)
    finally:
        put_back(r1)


def test_unknown_command(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    try:
        write_daemon_file(r1, MGMTD_CONF, OTHER + "no-such-command at all\n")
        restart_mgmtd(r1)
        kept_ok(r1)
    finally:
        put_back(r1)


def test_refused_section(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    section = (
        '!\nyang-config json\n{\n  "frr-defaults:defaults": {\n'
        '    "profile": "frr-defaults:no-such-profile"\n  }\n}\n'
    )
    try:
        write_daemon_file(r1, MGMTD_CONF, OTHER + section)
        restart_mgmtd(r1)
        kept_ok(r1)
    finally:
        put_back(r1)
