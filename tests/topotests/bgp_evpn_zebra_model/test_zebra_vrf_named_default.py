#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A kernel VRF device named default, the name of zebra's default VRF: zebra
ignores the device and logs an error, the default VRF keeps its id 0, its
routes and its kernel table, and removing the device changes nothing.

A kernel that refuses the name (RTNETLINK answers: Invalid argument) cannot
have the device: the module skips there.

r1 has the device when zebra starts (zebra reads it at startup) and gets it
again while zebra runs (zebra learns it from a kernel event).

The tests run in order and each starts from the state the one before left.
"""

import json
import os

import pytest
from lib import static_model
from lib import topotest
from lib.mgmt_edit import config
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

ERROR = "Kernel VRF device default(%d) has the default VRF's name: ignored"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    status, out, err = r1.net.cmd_status(
        "ip link add name default type vrf table 123", warn=False
    )
    if status != 0:
        tgen.stop_topology()
        # only the refusal of the name skips, any other failure is one
        assert "Invalid argument" in out + err, "ip link add: %s" % (out + err)
        pytest.skip("the kernel refuses a device named default: %s" % (out + err))
    r1.cmd_raises("ip link set dev default up")
    r1.load_frr_config(
        os.path.join(CWD, "vrf_default/r1/frr.conf"), extra_daemons=["staticd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, *args, count=60, wait=1):
    "Run check(*args) until it answers None (topotest.run_and_expect())."
    _, result = topotest.run_and_expect(
        lambda: check(*args), None, count=count, wait=wait
    )
    assert result is None, result


def add_device(router):
    "The kernel VRF device default, table 123, up. Returns its ifindex."
    router.cmd_raises("ip link add name default type vrf table 123")
    router.cmd_raises("ip link set dev default up")
    return int(router.cmd_raises("cat /sys/class/net/default/ifindex").strip())


def zebra_log(router):
    return router.run("cat %s/zebra.log" % router.gearlogdir)


def check_route(router, prefix, protocol):
    """zebra has prefix in the default VRF (id 0, table 254), selected and
    installed, and the kernel has it in its main table."""
    try:
        out = json.loads(router.vtysh_cmd("show ip route %s json" % prefix))
    except ValueError:
        return "no JSON answer for %s" % prefix
    want = {
        prefix: [
            {
                "protocol": protocol,
                "vrfId": 0,
                "vrfName": "default",
                "table": 254,
                "selected": True,
                "installed": True,
            }
        ]
    }
    result = topotest.json_cmp(out, want)
    if result is not None:
        return result
    if protocol == "static" and not kernel_blackhole(router, prefix):
        return "the kernel's main table has no blackhole %s" % prefix
    return None


def kernel_blackhole(router, prefix):
    """Whether the kernel's main table has the blackhole route prefix. A
    failed ip route show raises."""
    out = router.cmd_raises("ip -j route show table main %s" % prefix)
    routes = json.loads(out or "[]")
    return any(r.get("dst") == prefix and r.get("type") == "blackhole" for r in routes)


def check_vrf_unknown(router):
    """zebra has no VRF of the device: show vrf (a line "vrf NAME ..." per
    VRF but the default one, nothing else) lists none named default."""
    out = router.vtysh_cmd("show vrf", daemon="zebra")
    lines = [line.split() for line in out.splitlines() if line.strip()]
    if any(len(fields) < 2 or fields[0] != "vrf" for fields in lines):
        return "show vrf gave no list of VRFs: %s" % out
    if any(fields[1] == "default" for fields in lines):
        return "show vrf has it: %s" % out
    return None


def check_default_vrf(router, static):
    "The default VRF is whole: id 0, its routes, the static route static."
    for prefix, protocol in (("10.0.0.1/32", "connected"), (static, "static")):
        result = check_route(router, prefix, protocol)
        if result is not None:
            return result
    return check_vrf_unknown(router)


def test_device_at_startup_ignored(tgen):
    """The device existed when zebra started: zebra logged the error, the
    default VRF is whole and a static route added now is installed in the
    kernel's main table."""
    r1 = tgen.gears["r1"]
    ifindex = int(r1.cmd_raises("cat /sys/class/net/default/ifindex").strip())
    expect(check_default_vrf, r1, "10.97.0.0/24")
    assert ERROR % ifindex in zebra_log(r1)
    static_model.config(r1, "configure terminal\nip route 10.96.0.0/24 blackhole\n")
    expect(check_default_vrf, r1, "10.96.0.0/24")


def test_device_removed_changes_nothing(tgen):
    "The device removed: the default VRF stays whole."
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link del dev default")
    static_model.config(r1, "configure terminal\nip route 10.95.0.0/24 blackhole\n")
    expect(check_default_vrf, r1, "10.95.0.0/24")
    expect(check_default_vrf, r1, "10.97.0.0/24")


def test_device_added_while_running_ignored(tgen):
    """The device added while zebra runs: zebra logs the error, the default
    VRF stays whole, also for a static route added after."""
    r1 = tgen.gears["r1"]
    ifindex = add_device(r1)
    expect(
        lambda: None if ERROR % ifindex in zebra_log(r1) else "no error logged",
    )
    static_model.config(r1, "configure terminal\nip route 10.94.0.0/24 blackhole\n")
    expect(check_default_vrf, r1, "10.94.0.0/24")
    expect(check_default_vrf, r1, "10.97.0.0/24")
    r1.cmd_raises("ip link del dev default")
    expect(check_default_vrf, r1, "10.97.0.0/24")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
