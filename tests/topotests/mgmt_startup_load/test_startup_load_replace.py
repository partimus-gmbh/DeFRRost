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
  static SID staticd holds with behavior uN the behavior uDT6: the load is
  applied, staticd has uDT6 alone.
- Files that omit the static SIDs or the router ID of the vrf entry red: once
  loaded after a restart of mgmtd, staticd and zebra no longer hold them.
- A file that omits the block of r1-eth0, which the kernel has: zebra takes
  it as its first configuration, r1-eth0 stays and loses the address.
- A load that mgmtd refuses after a restart of mgmtd: zebra and staticd
  keep what they hold and forward on it, mgmtd shows them not in sync. A
  command in a configuration session meanwhile is validated by them and
  applied to neither. A later load that is applied replaces running with
  its file and brings both into sync with it: what they held before and
  the command are gone.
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
from lib.static_sids import sid, sid_behavior, sid_header, sid_lines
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

P_MIX = sid(7)
P_GONE = sid(6)
P_KEEP = sid(5)
P_TEXT = sid(4)
P_NEW = sid(3)
P_FINAL = sid(2)
UN = "uN"
UDT6 = "uDT6 vrf default"
IFACE = "interface r1-eth0\n ip address 192.0.2.2/24\nexit\n"
RED_ID = "10.42.0.1"
# zebra's router ID of the vrf entry red, a section that comes after every
# CLI text of a file: vtysh reads no CLI after the divider
RED = (
    """!
yang-config json
{
  "frr-vrf:vrf": [
    {
      "name": "red",
      "frr-router:router": {
        "router-id": "%s"
      }
    }
  ]
}
"""
    % RED_ID
)


def statics(*lines):
    "The text of static SIDs, each line a prefix and its behavior."
    sids = [
        "sid %s locator MAIN behavior %s" % tuple(line.split(" ", 1)) for line in lines
    ]
    return "\n".join(sid_header() + sids + ["exit", "exit", "exit"]) + "\n"


# a VRF's own L3VNI in the YANG section, below the classic list
LIB_VNI = """!
yang-config json
{
  "frr-vrf:lib": {
    "vrf": [
      {
        "name": "red",
        "frr-zebra:zebra": {
          "l3vni-id": 4242
        }
      }
    ]
  }
}
"""
OLD = IFACE + statics(P_MIX + " " + UN, P_GONE + " " + UN) + RED
GATEWAY_FOR_BLACKHOLE = IFACE + statics(P_MIX + " " + UDT6, P_GONE + " " + UN) + RED
WITHOUT_SIDS = IFACE + RED
WITHOUT_RED = IFACE
KEEP = IFACE + statics(P_KEEP + " " + UN) + RED
REFUSED = (
    statics(P_TEXT + " " + UN)
    + """!
yang-config json
{
  "frr-defaults:defaults": {
    "profile": "frr-defaults:no-such-profile"
  }
}
"""
)
FINAL = IFACE + statics(P_FINAL + " " + UN)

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


def behaviors(router, prefix):
    "The behavior of staticd's static SID prefix as a list, empty without it."
    behavior = sid_behavior(router, prefix)
    return [behavior] if behavior else []


def sids_ok(router, want):
    "staticd's static SIDs of want ({prefix: behaviors}), within 30 s."

    def check():
        got = {prefix: behaviors(router, prefix) for prefix in want}
        return None if got == want else "SIDs %s, want %s" % (got, want)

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


def red_id(router):
    "zebra's router ID of the vrf entry red, None where unset."
    vrfs = daemon_running(router, "zebra").get("frr-vrf:vrf", [])
    for vrf in vrfs:
        if vrf.get("name") == "red":
            return vrf.get("frr-router:router", {}).get("router-id")
    return None


def red_id_ok(router, want):
    def check():
        got = red_id(router)
        return None if got == want else "zebra's router ID of red %s" % got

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
    sids_ok(r1, {P_MIX: ["uN"], P_GONE: ["uN"]})
    red_id_ok(r1, RED_ID)


def test_vrf_vni_line_refused(tgen):
    """A file with a VRF's own L3VNI (`vni N` in a vrf), which zebra no
    longer has: vtysh refuses the line as an unknown command and the
    whole file, nothing of it is applied."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    text = (
        IFACE
        + "vrf red\n vni 4242\nexit-vrf\n"
        + statics(P_MIX + " " + UN, P_GONE + " " + UN, P_NEW + " " + UN)
        + RED
    )
    status, out = load(r1, text, "vtysh -f " + FRR_CONF)
    assert status != 0, "vtysh -f accepted the file:\n%s" % out
    assert "line 5: % Unknown command" in out, out
    sids_ok(r1, {P_MIX: ["uN"], P_GONE: ["uN"], P_NEW: []})
    red_id_ok(r1, RED_ID)


def test_vrf_vni_leaf_refused(tgen):
    """A file whose YANG section has a VRF's own L3VNI (frr-zebra's
    l3vni-id below /frr-vrf:lib): refused, nothing of it is applied."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    text = statics(P_MIX + " " + UN, P_GONE + " " + UN, P_NEW + " " + UN) + LIB_VNI
    status, out = load(r1, text, "vtysh -f " + FRR_CONF)
    assert status != 0, "vtysh -f accepted the file:\n%s" % out
    sids_ok(r1, {P_MIX: ["uN"], P_GONE: ["uN"], P_NEW: []})
    red_id_ok(r1, RED_ID)


def test_other_behavior_for_a_sid(tgen):
    "staticd validates the load against what mgmtd sends it, not what it held."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_connected(r1, ["zebra", "staticd"])
    load_ok(r1, GATEWAY_FOR_BLACKHOLE, "vtysh -b -d mgmtd")
    sids_ok(r1, {P_MIX: ["uDT6"], P_GONE: ["uN"]})
    in_sync_ok(r1)


def test_omitted_sids_go(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_connected(r1, ["zebra", "staticd"])
    load_ok(r1, WITHOUT_SIDS, "vtysh -b -d mgmtd")
    sids_ok(r1, {P_MIX: [], P_GONE: []})
    in_sync_ok(r1)


def test_omitted_vrf_setting_goes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_connected(r1, ["zebra", "staticd"])
    load_ok(r1, WITHOUT_RED, "vtysh -b -d mgmtd")
    red_id_ok(r1, None)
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
    load_ok(r1, RED, "vtysh -b -d mgmtd")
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
    sids_ok(r1, {P_KEEP: ["uN"]})
    red_id_ok(r1, RED_ID)

    restart_mgmtd(r1)
    wait_connected(r1, ["zebra", "staticd"])
    status, out = load(r1, REFUSED, "vtysh -b -d mgmtd")
    assert status != 0, "vtysh -b accepted the file:\n%s" % out
    ok, why = topotest.run_and_expect(
        lambda: startup_config(r1), LOADED, count=40, wait=0.5
    )
    assert ok, why
    not_in_sync_ok(r1)
    sids_ok(r1, {P_KEEP: ["uN"], P_TEXT: []})
    red_id_ok(r1, RED_ID)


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
    """A command in a configuration session while running holds nothing of
    the refused file: staticd validates it, applies nothing, keeps
    what it holds and stays not in sync."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    run_ok(
        r1,
        "vtysh -c 'configure terminal' %s"
        % " ".join("-c '%s'" % line for line in sid_lines(P_NEW)),
    )
    not_in_sync_ok(r1)
    sids_ok(r1, {P_KEEP: ["uN"], P_NEW: []})
    red_id_ok(r1, RED_ID)


def test_later_load_brings_into_sync(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    load_ok(r1, FINAL, "vtysh -b -d mgmtd")
    in_sync_ok(r1)
    # running is the file: the refused file applied nothing, and the boot
    # load replaces the command
    sids_ok(
        r1,
        {
            P_FINAL: ["uN"],
            P_NEW: [],
            P_TEXT: [],
            P_KEEP: [],
            P_MIX: [],
        },
    )
    red_id_ok(r1, None)


def test_without_a_load(tgen):
    """mgmtd and staticd restart and nobody loads: staticd holds nothing
    and gets running at the bound, zebra holds configuration and stays
    not in sync after it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    load_ok(r1, KEEP, "vtysh -f " + FRR_CONF)
    red_id_ok(r1, RED_ID)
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
    red_id_ok(r1, RED_ID)
    assert running_config(r1) != WHOLE
