#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A full replay of zebra that could not read the kernel's MACs completely,
at a model bgpd (r1: zebra, mgmtd, bgpd --model), seen at the VTEP
r2:

- r1's zebra stopped, the silent host's MAC removed from r1's bridge while
  it is away, zebra started again with every kernel read of its full
  replay failing (a test command of a development build, set while mgmtd
  is stopped, so before zebra reads anything): the replay is incomplete,
  bgpd keeps the MAC it has from the old zebra and r2 keeps it;
- bgpd asks again by itself, with a growing interval while the reads
  fail; the kernel reads working again, a full replay completes without
  any other event: the MAC zebra no longer has is gone at r2.

r1 has the tenant RED with br100 (VNI 100) in VRF RED. A host that never
sends sits behind dummy100 in br100: a static entry of r1's bridge.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys
import signal

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
SILENT_MAC = "00:00:5e:00:53:51"
FAIL_READS = "zebra test evpn replay fail-reads"
INCOMPLETE = "zebra could not read all of the kernel's MACs and neighbors"

BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    }
}


def services(vnis):
    "The domain dc and the tenant RED with a bridge domain per VNI."
    return {
        MODULE: {
            "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
            "l3vpn": [
                {
                    "name": "RED",
                    "vpls": [
                        {
                            "name": "bd%d" % vni,
                            "domain": [{"name": "dc", "evpn": {"vni": vni}}],
                        }
                        for vni in vnis
                    ],
                }
            ],
        }
    }


def add_vni(router, vni, vrf=None):
    "A traditional VXLAN device for vni in a bridge br<vni> of its own."
    bridge, dev = "br%d" % vni, "vxlan%d" % vni
    router.cmd_raises("ip link add %s type bridge" % bridge)
    if vrf:
        router.cmd_raises("ip link set %s master %s" % (bridge, vrf))
    router.cmd_raises(
        "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
        % (dev, vni, LO[router.name])
    )
    router.cmd_raises("ip link set %s master %s addrgenmode none" % (dev, bridge))
    router.cmd_raises("ip link set %s up" % bridge)
    router.cmd_raises("ip link set %s up" % dev)


def build_topo(tgen):
    "r1 and r2 on s1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    add_vni(r1, 100, "RED")
    add_vni(tgen.gears["r2"], 100)
    r1.cmd_raises("ip link add dummy100 type dummy")
    r1.cmd_raises("ip link set dummy100 master br100")
    r1.cmd_raises("ip link set dummy100 up")
    r1.cmd_raises("bridge fdb add %s dev dummy100 master static" % SILENT_MAC)
    r1.load_frr_config(
        os.path.join(CWD, "replay_incomplete/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "replay_incomplete/r2/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


#
# what the routers show
#


def silent_rds_at_r2(tgen):
    """The RDs of the silent host's RT-2 at r2. A show that answers no
    JSON object fails: it must not read as "no route"."""
    out = tgen.gears["r2"].vtysh_cmd("show bgp l2vpn evpn route type macip json")
    parsed = json.loads(out)
    assert isinstance(parsed, dict), "show bgp l2vpn evpn route at r2: %s" % out
    return sorted(
        rd
        for rd, entry in parsed.items()
        if isinstance(entry, dict)
        and any(p.startswith("[") and SILENT_MAC in p for p in entry)
    )


def silent_at_r2(tgen, rds):
    "A check: the silent host's RT-2 at r2 is under exactly the RDs rds."

    def check():
        got = silent_rds_at_r2(tgen)
        return None if got == sorted(rds) else "the silent host at r2 under %s" % got

    return check


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backends(r1, names, present=True):
    "A check: the daemons names are backends of mgmtd (present), or none of them is."

    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        missing = [n for n in names if (n in out) != present]
        return None if not missing else "backends %s: %s" % (missing, out)

    return check


def log_of(router, daemon):
    "The log of daemon on router."
    return router.run("cat %s/%s.log" % (router.gearlogdir, daemon))


def start_zebra(router):
    """Start router's zebra as the harness does, without waiting for mgmtd
    (the harness does). The daemon must not keep the command's output
    open."""
    router.cmd_raises(
        "cd %s && /usr/lib/frr/zebra --command-log-always --log file:zebra.log"
        " --log-level debug -d </dev/null >/dev/null 2>&1" % router.gearlogdir
    )


def zebra_cmd(router, command):
    """A check: command given to zebra alone (vtysh -d zebra), which runs
    while mgmtd is stopped."""

    def check():
        status, out, err = router.net.cmd_status(
            "vtysh -d zebra -c '%s'" % command, warn=False
        )
        if status == 0 and "Unknown command" not in out:
            return None
        return "zebra did not take '%s': %s %s" % (command, out, err)

    return check


#
# the tests
#


def test_base_and_bridge_domain(tgen):
    "The base instance, the domain and bd100: r2 has the silent host."
    r1 = tgen.gears["r1"]
    expect(backends(r1, ["bgpd", "zebra"]), "bgpd or zebra is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    expect(lambda: check_session(tgen), "no session")
    edit_ok(r1, "merge", ROOT, services((100,)))
    expect(silent_at_r2(tgen, ["10.0.0.1:100"]), "the silent host is not at r2")


def test_incomplete_replay_keeps_then_complete_replay_drops(tgen):
    """The silent host's MAC removed while zebra is stopped; zebra back
    with its kernel reads failing: the replay is incomplete, bgpd keeps the
    MAC (r2 has it) and asks again later, not in a loop. The reads working
    again, with no other event: a full replay completes, and the MAC zebra
    no longer has is gone at r2."""
    r1 = tgen.gears["r1"]
    if "Unknown command" in r1.vtysh_cmd("no " + FAIL_READS):
        pytest.skip("zebra has no EVPN replay test command (no development build)")

    bgpd_at = len(log_of(r1, "bgpd"))
    r1.net.killRouterDaemons(["zebra"])
    expect(backends(r1, ["zebra"], present=False), "zebra did not stop")
    r1.cmd_raises("bridge fdb del %s dev dummy100 master static" % SILENT_MAC)

    # zebra reads nothing before mgmtd sends its configuration
    mgmtd = r1.claim_locked_pidfile("/var/run/frr/mgmtd.pid")
    assert mgmtd is not None, "mgmtd does not run on r1"
    assert mgmtd.signal(signal.SIGSTOP), "mgmtd on r1 exited"
    try:
        start_zebra(r1)
        expect(zebra_cmd(r1, FAIL_READS), "the failing reads not set", count=30)
    finally:
        continued = mgmtd.signal(signal.SIGCONT)
        mgmtd.close()
    assert continued, "mgmtd on r1 exited while it was stopped"
    expect(backends(r1, ["zebra"]), "zebra did not come back")

    def incomplete_swept():
        log = log_of(r1, "bgpd")[bgpd_at:]
        at = log.find(INCOMPLETE)
        if at < 0:
            return "no incomplete replay at bgpd"
        if "Rx EVPN_REPLAY_SYNC" not in log[at:]:
            return "the incomplete replay is not swept yet"
        return None

    expect(incomplete_swept, "bgpd did not take an incomplete replay")
    expect(lambda: check_session(tgen), "no session after zebra came back")
    assert (
        silent_at_r2(tgen, ["10.0.0.1:100"])() is None
    ), "an incomplete replay dropped the silent host"

    # bgpd asks again with an interval that grows: no loop of requests
    incompletes = log_of(r1, "bgpd")[bgpd_at:].count(INCOMPLETE)
    assert 1 <= incompletes <= 20, "%d incomplete replays at bgpd" % incompletes

    done_at = len(log_of(r1, "bgpd"))
    r1.vtysh_cmd("no " + FAIL_READS)

    def complete_done():
        "A full replay asked by bgpd itself completes after the reads work."
        log = log_of(r1, "bgpd")[done_at:]
        lines = [
            ln
            for ln in log.splitlines()
            if "Rx EVPN_REPLAY_DONE vrf" in ln and " scope 0 " in ln
        ]
        if not any(
            "(incomplete)" not in ln and "(not ready)" not in ln for ln in lines
        ):
            return "no complete DONE of a full replay yet: %s" % lines
        return None

    # the interval between the requests reaches 30 seconds
    expect(complete_done, "no complete full replay without a new event", count=120)
    expect(
        silent_at_r2(tgen, []),
        "the MAC zebra no longer has stays at r2 after a complete replay",
    )


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
