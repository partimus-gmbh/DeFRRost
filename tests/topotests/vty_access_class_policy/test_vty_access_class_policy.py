#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The access-class of the VTY names an access-list that mgmtd holds: every
daemon with a TCP vty applies it from the list mgmtd sends it, staticd
and bfdd as zebra does.

r1 runs mgmtd, zebra, staticd and bfdd.
"""

import os

import pytest
from lib.mgmt_edit import config, config_loads_ok, native_edit_ok
from lib.topogen import Topogen, get_topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd, pytest.mark.bfdd]

CWD = os.path.dirname(os.path.realpath(__file__))

# the TCP vty ports (lib/libfrr.h)
PORTS = {"zebra": 2601, "staticd": 2616, "bfdd": 2617}
LOCAL = "127.0.0.1/32"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=["staticd", "bfdd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def acl(name, action):
    entry = {"sequence": 5, "action": action, "ipv4-prefix": LOCAL}
    return {
        "frr-filter:lib": {
            "access-list": [{"type": "ipv4", "name": name, "entry": [entry]}]
        }
    }


def vty_answers(router, port):
    """A TCP connection to the vty at port: what the daemon wrote before
    it closed or within 2 s. Empty when it refused the connection."""
    cmd = "exec 3<>/dev/tcp/127.0.0.1/%d && timeout 2 cat <&3" % port
    return router.cmd("timeout 5 bash -c '%s'" % cmd)


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_vtys(router, admitted):
    wrong = {}
    for daemon, port in PORTS.items():
        out = vty_answers(router, port)
        if bool(out.strip()) != admitted:
            wrong[daemon] = out
    assert not wrong, "admitted %s expected, vtys answered %s" % (admitted, wrong)


def test_started(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_vtys(r1, True)


def test_access_class_follows_list(tgen):
    """access-class VTY admits the connection while VTY permits it and
    refuses it while VTY denies it, on each vty."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    native_edit_ok(r1, "merge", "/", acl("VTY", "permit"))
    config(r1, "configure terminal\nline vty\n access-class VTY\n")
    wait_vtys(r1, True)
    native_edit_ok(r1, "merge", "/", acl("VTY", "deny"))
    wait_vtys(r1, False)
    native_edit_ok(r1, "merge", "/", acl("VTY", "permit"))
    wait_vtys(r1, True)
    config(r1, "configure terminal\nline vty\n no access-class VTY\n")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
