#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A backend's first configuration replaces everything it subscribed to, and
a backend that outlives mgmtd with configuration gets none before running
is whole again.

r1 runs mgmtd, zebra and staticd. The tests run in order, each from the
state the one before left.

- Neither zebra nor staticd writes configuration of its own under what it
  subscribed: zebra has no `affinity-map`, staticd no `vrf`.
- mgmtd restarts alone and `vtysh -b -d mgmtd` loads a file that gives a
  prefix staticd holds as blackhole a gateway next hop: the load is
  applied, staticd has the gateway alone.
- Files that omit the static routes or zebra's `no ip nht resolve-via-default`
  of a VRF: once loaded after a restart of mgmtd, staticd and zebra no
  longer hold them.
- A file that omits the block of r1-eth0, which the kernel has: zebra takes
  it as its first configuration, r1-eth0 stays and loses the address.
- A load that mgmtd refuses after a restart of mgmtd: zebra and staticd
  keep what they hold and forward on it, mgmtd shows them not in sync. A
  command in a configuration session meanwhile is validated by them and
  applied to neither. A later load that is applied brings both into sync
  with running, and what they held before is gone.
- mgmtd and staticd restart, nobody loads: staticd holds nothing and gets
  its first configuration at the bound, zebra holds configuration and
  stays not in sync past it.
"""

import json
import os
import sys
import time

import pytest
from lib import topotest
from lib import vty_recorder
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import (
    BOUND,
    FRR_CONF,
    LOADED,
    NOT_IN_SYNC,
    NOT_WHOLE,
    TIMED_OUT,
    WHOLE,
    adapter_lines,
    adapters_json,
    held_ok,
    in_sync_ok,
    initial_configs,
    not_in_sync_ok,
    restart_mgmtd,
    run_ok,
    running_config,
    startup_config,
    wait_connected,
    wait_first_config,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

P_MIX = "10.1.7.0/24"
P_GONE = "10.1.6.0/24"
P_KEEP = "10.1.5.0/24"
P_TEXT = "10.1.4.0/24"
P_NEW = "10.1.3.0/24"
P_FINAL = "10.1.2.0/24"
GATEWAY = "192.0.2.1"
IFACE = "interface r1-eth0\n ip address 192.0.2.2/24\nexit\n"
RED_OFF = "vrf red\n no ip nht resolve-via-default\nexit-vrf\n"


def statics(*lines):
    return "".join("ip route %s\n" % line for line in lines)


OLD = IFACE + RED_OFF + statics(P_MIX + " Null0", P_GONE + " Null0")
GATEWAY_FOR_BLACKHOLE = (
    IFACE + RED_OFF + statics(P_MIX + " " + GATEWAY, P_GONE + " Null0")
)
WITHOUT_ROUTES = IFACE + RED_OFF
WITHOUT_RED = IFACE
KEEP = IFACE + RED_OFF + statics(P_KEEP + " Null0")
REFUSED = (
    statics(P_TEXT + " Null0")
    + """!
yang-config json
{
  "frr-defaults:defaults": {
    "profile": "frr-defaults:no-such-profile"
  }
}
"""
)
FINAL = IFACE + statics(P_FINAL + " Null0")

STARTED = []


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    # the tests load frr.conf themselves
    r1.net.skip_unified_vtysh = True
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def nexthops(router, prefix):
    "The next hops of zebra's route to prefix: gateways, or 'blackhole'."
    out = json.loads(router.vtysh_cmd("show ip route %s json" % prefix) or "{}")
    got = []
    for entry in out.get(prefix, []):
        for nh in entry.get("nexthops", []):
            got.append(nh.get("ip") or ("blackhole" if nh.get("blackhole") else nh))
    return sorted(got)


def routes_ok(router, want):
    "zebra's routes to the prefixes of want ({prefix: next hops}), within 30 s."

    def check():
        got = {prefix: nexthops(router, prefix) for prefix in want}
        return None if got == want else "routes %s, want %s" % (got, want)

    ok, why = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert ok, why


def daemon_running(router, daemon):
    "daemon's own running configuration, as JSON."
    command = "show configuration running json %s" % daemon
    status, out, err = router.net.cmd_status(
        "vtysh -d %s -c '%s'" % (daemon, command), warn=False
    )
    assert status == 0, "%s failed (%d): %s%s" % (command, status, out, err)
    try:
        return json.loads(out)
    except ValueError as error:
        raise AssertionError("%s: no JSON (%s):\n%s" % (command, error, out))


def red_resolve(router):
    "zebra's own leaf resolve-via-default of VRF red, None where unset."
    vrfs = daemon_running(router, "zebra").get("frr-vrf:lib", {}).get("vrf", [])
    for vrf in vrfs:
        if vrf.get("name") == "red":
            return vrf.get("frr-zebra:zebra", {}).get("resolve-via-default")
    return None


def red_resolve_ok(router, want):
    def check():
        got = red_resolve(router)
        return None if got == want else "zebra's red resolve-via-default %s" % got

    ok, why = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert ok, why


def load(router, text, command):
    "Write text into frr.conf and run command. Returns (status, output)."
    write_daemon_file(router, FRR_CONF, text)
    status, out, err = router.net.cmd_status(command, warn=False)
    return status, out + err


def load_ok(router, text, command):
    status, out = load(router, text, command)
    assert status == 0, "%s exited %d:\n%s" % (command, status, out)


def local_command(router, daemon, command):
    "The result code of command in a configuration session of daemon's vty."
    steps = [
        ["a", daemon, "enable", vty_recorder.CMD_SUCCESS],
        ["a", daemon, "configure terminal", vty_recorder.CMD_SUCCESS],
        ["a", daemon, command],
    ]
    replies = vty_recorder.run_steps(router, steps)
    assert len(replies) == 3, "the session stopped at its setup: %s" % replies
    return replies[2]


def test_zebra_has_no_affinity_map(tgen):
    r1 = tgen.gears["r1"]
    wait_connected(r1, ["zebra"])
    reply = local_command(r1, "zebra", "affinity-map blue bit-position 1")
    assert reply.code == vty_recorder.CMD_ERR_NO_MATCH, "zebra answered %s: %r" % (
        vty_recorder.code_name(reply.code),
        reply.output,
    )


def test_staticd_has_no_vrf(tgen):
    r1 = tgen.gears["r1"]
    wait_connected(r1, ["staticd"])
    reply = local_command(r1, "staticd", "vrf blue")
    assert reply.code == vty_recorder.CMD_ERR_NO_MATCH, "staticd answered %s: %r" % (
        vty_recorder.code_name(reply.code),
        reply.output,
    )


def test_first_load(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_ok(r1)
    load_ok(r1, OLD, "vtysh -b")
    wait_first_config(r1)
    assert startup_config(r1) == LOADED
    routes_ok(r1, {P_MIX: ["blackhole"], P_GONE: ["blackhole"]})
    red_resolve_ok(r1, False)


def test_gateway_for_a_blackhole_route(tgen):
    "staticd validates the load against what mgmtd sends it, not what it held."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_connected(r1, ["zebra", "staticd"])
    load_ok(r1, GATEWAY_FOR_BLACKHOLE, "vtysh -b -d mgmtd")
    routes_ok(r1, {P_MIX: [GATEWAY], P_GONE: ["blackhole"]})
    in_sync_ok(r1)


def test_omitted_routes_go(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_connected(r1, ["zebra", "staticd"])
    load_ok(r1, WITHOUT_ROUTES, "vtysh -b -d mgmtd")
    routes_ok(r1, {P_MIX: [], P_GONE: []})
    in_sync_ok(r1)


def test_omitted_vrf_setting_goes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_connected(r1, ["zebra", "staticd"])
    load_ok(r1, WITHOUT_RED, "vtysh -b -d mgmtd")
    red_resolve_ok(r1, None)
    in_sync_ok(r1)


def kernel_addresses(router, ifname):
    "The IPv4 addresses the kernel has on ifname, None where it has no ifname."
    status, out, _ = router.net.cmd_status(
        "ip -4 -o addr show dev %s" % ifname, warn=False
    )
    if status:
        return None
    return sorted(line.split()[3] for line in out.splitlines() if line.strip())


def test_omitted_interface_goes(tgen):
    """zebra holds the block of r1-eth0 and the file omits it: zebra takes
    the file as its first configuration, without a refusal and so without
    a reconnect, and r1-eth0 stays without the address."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "192.0.2.2/24" in kernel_addresses(r1, "r1-eth0")
    restart_mgmtd(r1)
    wait_connected(r1, ["zebra", "staticd"])
    load_ok(r1, RED_OFF, "vtysh -b -d mgmtd")
    in_sync_ok(r1)

    def check():
        got = kernel_addresses(r1, "r1-eth0")
        return None if got == [] else "the kernel has on r1-eth0: %s" % got

    ok, why = topotest.run_and_expect(check, None, count=40, wait=0.5)
    assert ok, why
    out = json.loads(r1.vtysh_cmd("show interface r1-eth0 json"))
    assert out.get("r1-eth0", {}).get("administrativeStatus") == "up", out


def test_refused_load_keeps_backends(tgen):
    """A refused load leaves zebra and staticd on what they hold, not in
    sync, though mgmtd's startup configuration is complete."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    # at run time, while in sync: applied
    load_ok(r1, KEEP, "vtysh -f " + FRR_CONF)
    routes_ok(r1, {P_KEEP: ["blackhole"]})
    red_resolve_ok(r1, False)

    restart_mgmtd(r1)
    wait_connected(r1, ["zebra", "staticd"])
    status, out = load(r1, REFUSED, "vtysh -b -d mgmtd")
    assert status != 0, "vtysh -b accepted the file:\n%s" % out
    ok, why = topotest.run_and_expect(
        lambda: startup_config(r1), LOADED, count=40, wait=0.5
    )
    assert ok, why
    not_in_sync_ok(r1)
    routes_ok(r1, {P_KEEP: ["blackhole"], P_TEXT: []})
    red_resolve_ok(r1, False)


def test_adapters_json(tgen):
    "The JSON of the show says what its text says."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    data = adapters_json(r1)
    startup = data.get("startupConfig", {})
    assert startup.get("state") == "complete", data
    assert startup.get("runningWhole") is False, data
    adapters = {a.get("name"): a for a in data.get("adapters", [])}
    for daemon in ("zebra", "staticd"):
        got = adapters.get(daemon, {})
        assert got.get("initialConfig") == NOT_IN_SYNC, data
        assert got.get("holdsConfig") is True, data


def test_manual_edit_applies_nothing(tgen):
    """A command in a configuration session while running holds only the
    text of the refused file: staticd validates it, applies nothing, keeps
    what it holds and stays not in sync."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    run_ok(r1, "vtysh -c 'configure terminal' -c 'ip route %s Null0'" % P_NEW)
    not_in_sync_ok(r1)
    routes_ok(r1, {P_KEEP: ["blackhole"], P_NEW: []})
    red_resolve_ok(r1, False)


def test_later_load_brings_into_sync(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    load_ok(r1, FINAL, "vtysh -b -d mgmtd")
    in_sync_ok(r1)
    # running: the text of the refused file, the command and the file
    routes_ok(
        r1,
        {
            P_FINAL: ["blackhole"],
            P_NEW: ["blackhole"],
            P_TEXT: ["blackhole"],
            P_KEEP: [],
            P_MIX: [],
        },
    )
    red_resolve_ok(r1, None)


def test_without_a_load(tgen):
    """mgmtd and staticd restart and nobody loads: staticd holds nothing
    and gets running at the bound, zebra holds configuration and stays
    not in sync after it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    load_ok(r1, KEEP, "vtysh -f " + FRR_CONF)
    red_resolve_ok(r1, False)
    r1.net.killRouterDaemons(["mgmtd", "staticd"])
    started = time.monotonic()
    error = r1.net.startRouterDaemons(["mgmtd", "staticd"], replay_config=False)
    assert error == "", "starting mgmtd and staticd: %s" % error
    held_ok(r1)
    holds = adapter_lines(r1, "Holds-Config")
    assert holds.get("zebra") == "yes" and holds.get("staticd") == "no", holds

    wait_first_config(r1, ["staticd"], timeout=BOUND + 30)
    took = time.monotonic() - started
    assert took >= BOUND, "staticd got running %.1f s after the start" % took
    assert startup_config(r1) == TIMED_OUT
    assert initial_configs(r1).get("staticd") == "sent"
    state = running_config(r1)
    assert state and state.startswith(NOT_WHOLE), state
    not_in_sync_ok(r1, ["zebra"])
    red_resolve_ok(r1, False)
    assert running_config(r1) != WHOLE
