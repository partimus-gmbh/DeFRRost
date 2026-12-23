#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
VNIs nobody declares while zebra starts, before it has a configuration, and
on a node without an EVPN domain. The devices are in conftest.py.
"""

import json
import os
import subprocess
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.mgmt_edit import SERVICES, SERVICES_TOP, datastore
from lib.topogen import get_topogen
from lib.topolog import logger
from vni_undeclared_common import (
    CARRIED,
    LIST,
    LOOKS,
    UNDECLARED,
    changed,
    device_commands,
    edit,
    expect,
    expect_list,
    expect_logged,
    in_show,
    in_tree,
    kill,
    log,
    logged,
    quiet,
    restore_daemons,
    run,
    show_evpn,
    start,
    vnis,
    wait_until,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


L3VPN = "/frr-vrf:vrf[name='red']/frr-services:l3vpn"
NO_CONFIGURATION = "no configuration yet"


def reason(router):
    return show_evpn(router).get("undeclaredVnisReason")


def backends(router):
    "The daemons that mgmtd has a connection of."
    out = router.vtysh_cmd("show mgmt backend-adapter all json")
    return {adapter["name"] for adapter in json.loads(out).get("adapters", [])}


def start_zebra_alone(router):
    "zebra without mgmtd. The helper waits 30 s for their connection."
    kill(router, ["bgpd", "zebra", "mgmtd"])
    with pytest.raises(AssertionError, match="zebra failed to connect to mgmtd"):
        router.net.startRouterDaemons(["zebra"], replay_config=False)
    changed()


def test_no_domain(r1):
    """The domain goes with all that is in it: the list has every VNI and the log
    has nothing. It comes back: a line for the one that came without a domain."""
    want = sorted(UNDECLARED)
    expect_list(r1, LIST, "with the domain")
    expect(lambda: sorted(set(logged(r1)) & set(want)), want, "VNIs in the log", LOOKS)
    services = datastore(r1, "running", SERVICES)[SERVICES_TOP]
    l3vpn = datastore(r1, "running", L3VPN)
    quiet()
    since = len(log(r1))
    removed = [("remove", L3VPN, None)]
    removed += [
        ("remove", SERVICES + "/%s[name='%s']" % (kind, entry["name"]), None)
        for kind in ("vpls", "domain")
        for entry in services[kind]
    ]
    edit(r1, removed)
    try:
        run(r1, device_commands(270))
        everything = {**CARRIED, 270: ["vxlan270"]}
        expect_list(r1, everything, "without a domain")
        wait_until(time.monotonic() + LOOKS, "two looks")
        assert logged(r1, since) == [], "a line without a domain"
    finally:
        edit(
            r1,
            [
                ("merge", SERVICES, {SERVICES_TOP: services}),
                ("merge", L3VPN, l3vpn),
            ],
        )
    expect_logged(r1, since, [270], "the domain is back")


def test_every_show_of_a_new_zebra(r1):
    """Asked all the time while it starts: in every show there is no
    configuration yet, or vxlan0 is not known, or its VNIs are there."""
    asks = "for i in $(seq 150); do vtysh -c 'show evpn json' 2>/dev/null; echo =; done"
    reader = None
    try:
        kill(r1, ["zebra"])
        reader = r1.popen(["sh", "-c", asks], stdout=subprocess.PIPE)
        start(r1, ["zebra"])
        expect_list(r1, LIST, "the new zebra's list")
    finally:
        output = reader.communicate(timeout=120)[0] if reader else b""
        restore_daemons(r1)
    if isinstance(output, bytes):
        output = output.decode()
    # before zebra listens the answer is a line of vtysh or nothing
    shows = [json.loads(o) for o in output.split("\n=\n") if o.strip()[:1] == "{"]
    assert shows, output[:500]
    waiting = 0
    for data in shows:
        entries = {e["vni"]: e["devices"] for e in data.get("undeclaredVnis", [])}
        found = {vni for vni in entries if "vxlan0" in entries[vni]}
        if data.get("undeclaredVnisReason"):
            assert "undeclaredVnis" not in data, data
        elif "vxlan0" in data.get("undeclaredUnknownDevices", []):
            assert not found, data
        else:
            assert found >= {301, 302, 303}, data
            continue
        waiting += 1
    logger.info("%d of %d shows had to wait", waiting, len(shows))


def test_zebra_before_mgmtd(r1):
    """zebra runs and mgmtd does not: it says that it has no configuration, and
    has no list and no line. mgmtd starts: the list, and one line of each."""
    since = len(log(r1))
    try:
        start_zebra_alone(r1)
        expect(lambda: reason(r1), NO_CONFIGURATION, "zebra without mgmtd")
        assert "undeclaredVnis" not in show_evpn(r1), "a list without a configuration"
        assert logged(r1, since) == [], "a line without a configuration"
        start(r1, ["mgmtd", "bgpd"], load=True)
        expect_list(r1, LIST, "the configuration is there")
        assert reason(r1) is None, "the configuration is there"
        expect_logged(r1, since, UNDECLARED, "the configuration is there")
    finally:
        restore_daemons(r1)


def test_configuration_loaded_late(r1):
    """mgmtd starts and nothing loads its file: the services tree has no list. A
    minute later mgmtd takes that for the configuration: the list has every VNI,
    and there is no line. Then the file is loaded: the list is as ever, and one
    line of each."""
    since = len(log(r1))
    try:
        start_zebra_alone(r1)
        start(r1, ["mgmtd"])
        # mgmtd waits a minute for its file, and has zebra by then
        expect(lambda: "zebra" in backends(r1), True, "zebra at mgmtd")
        assert in_tree(r1) == {}, "the services tree without a configuration"
        assert reason(r1) == NO_CONFIGURATION, "mgmtd still waits for its file"
        expect(lambda: in_show(r1), CARRIED, "an empty configuration", count=100)
        assert reason(r1) is None, "an empty configuration"
        wait_until(time.monotonic() + LOOKS, "two looks")
        assert logged(r1, since) == [], "a line without a domain"
        r1.cmd_raises("vtysh -b")
        start(r1, ["bgpd"])
        expect_list(r1, LIST, "the file is loaded")
        expect_logged(r1, since, UNDECLARED, "the file is loaded")
    finally:
        restore_daemons(r1)
    expect(lambda: vnis(r1), {"100", "3001"}, "the VNIs zebra serves")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
