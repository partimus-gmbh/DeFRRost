#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
No frr.conf: running is whole once mgmtd read and committed every file of
its own that exists. A file that exists and cannot be read, a line it
does not know, a YANG section it refuses, a batch of lines refused at its
commit before the end of the read, the line that declares a load
complete, and a read that stops early (`exit` or `quit` at the top level
with lines behind it) leave running not whole:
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


def own_conf():
    with open(os.path.join(CWD, "r1/mgmtd.conf")) as conf:
        return conf.read()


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
    write_daemon_file(router, MGMTD_CONF, own_conf())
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


@pytest.mark.parametrize("word", ["exit", "quit"])
def test_early_exit(tgen, word):
    """The file has word at the top level after its first line, the rest of
    it behind: the read stops there and is not complete."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    first, rest = own_conf().split("\n", 1)
    try:
        write_daemon_file(r1, MGMTD_CONF, first + "\n" + word + "\n" + OTHER + rest)
        restart_mgmtd(r1)
        kept_ok(r1)
    finally:
        put_back(r1)


def test_exit_at_the_end(tgen):
    "An exit with nothing but comments behind it ends a complete read."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    try:
        write_daemon_file(r1, STATICD_CONF, OTHER + "exit\n!\n")
        restart_mgmtd(r1)
        in_sync_ok(r1)
        route_ok(r1)
        assert has_route(r1, P_OTHER), "staticd did not get staticd.conf"
    finally:
        put_back(r1)


def test_batch_refused_before_the_end(tgen):
    """A batch of lines that its commit refuses before the end of the read:
    the router lifetime of the interface is below its advertisement
    interval. A command that is no YANG command commits the batch, the
    commit at the end of the read has nothing left: the read is not
    complete."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    refused = (
        "interface r1-eth0\n"
        " ipv6 nd ra-interval 600\n"
        " ipv6 nd ra-lifetime 10\n"
        "exit\n"
        "service advanced-vty\n"
    )
    try:
        write_daemon_file(r1, MGMTD_CONF, OTHER + refused + "!\n")
        restart_mgmtd(r1)
        kept_ok(r1)
    finally:
        put_back(r1)


def test_declaration_in_a_file(tgen):
    "The line that declares a load complete is no line of a file."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    try:
        write_daemon_file(r1, MGMTD_CONF, OTHER + "XFRR_load_complete\n")
        restart_mgmtd(r1)
        kept_ok(r1)
    finally:
        put_back(r1)
