#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
With a model bgpd (r1, bgpd --model):

- all-instances/evpn-malformed-route-handling: each value, then removed
  (back to withdraw-single-nlri), as bgpd holds it (show bgp router json,
  show bgp state-text) and as it acts on an UPDATE of a peer with a
  well-formed route FIRST and a malformed RT-2 in it, followed by an UPDATE
  with the route SENTINEL alone (lib/bgp_evpn_inject.py, run on the host
  inj as r1's iBGP neighbor 10.0.0.2, which r1 waits for).
- `bgp local-mac`: the hidden action exists in the enable node of a
  model bgpd and refuses as the classic command does: without the base
  instance, and for a VNI that is not live. Its positive case at a peer
  needs a live VNI and is in test_bgp_model_evpn_bridge_domains.py.

The tests run in order and each starts from the state the one before left.
"""

import os
import subprocess
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

INJECTOR = os.path.join(CWD, "../lib/bgp_evpn_inject.py")
INJ_IP = "10.0.0.2"
AS = 65000
BGP = "/frr-bgp:bgp"
LEAF = BGP + "/all-instances/evpn-malformed-route-handling"
BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": AS,
        "router-id": "10.0.0.1",
        "neighbor-defaults": {
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [
            {
                "address": INJ_IP,
                "remote-as": AS,
                "transport": {"passive-mode": True},
            }
        ],
    }
}
# The texts of bgpd/bgp_global_cfg.c, as the recorded table
# bgp_core_api_instance/vty_rows_process/local_mac.json has them.
NO_BASE = "Default BGP instance is not there"
NOT_LIVE = "Internal error"
LOCAL_MAC = "bgp local-mac vni 100 mac 00:00:5e:00:53:11 seq 5"
NO_LOCAL_MAC = "no bgp local-mac vni 100 mac 00:00:5e:00:53:11"

INJECTED = {"process": None}


def build_topo(tgen):
    "r1 and the injector host inj on s1."
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    tgen.add_host("inj", "%s/24" % INJ_IP, "via 10.0.0.1")
    switch.add_link(tgen.gears["inj"])


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model, mgmtd in front."
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "malformed_local_mac/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    stop_injector()
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def check_backend(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def handling_held(r1, value):
    "A check: bgpd runs with value (show bgp router json, show bgp state-text)."

    def check():
        out = r1.vtysh_cmd("show bgp router json", isjson=True)
        held = out.get("evpnMalformedRouteHandling")
        if held != value:
            return "evpnMalformedRouteHandling %s, expected %s" % (held, value)
        text = r1.vtysh_cmd("show bgp state-text")
        line = "bgp evpn malformed-route-handling %s" % value
        shown = [l for l in text.splitlines() if "malformed-route-handling" in l]
        want = [] if value == "withdraw-single-nlri" else [line]
        if shown != want:
            return "state-text shows %s, expected %s" % (shown, want)
        return None

    return check


def neighbor(r1):
    "r1's neighbor 10.0.0.2 as show bgp neighbors json has it, {} if none."
    out = r1.vtysh_cmd("show bgp neighbors %s json" % INJ_IP, isjson=True)
    return out.get(INJ_IP, {})


def evpn_af(nbr):
    return nbr.get("addressFamilyInfo", {}).get("l2VpnEvpn", {})


def start_injector(tgen):
    inj = tgen.gears["inj"]
    logfile = os.path.join(inj.logdir, "inj", "bgp_evpn_inject.log")
    os.makedirs(os.path.dirname(logfile), exist_ok=True)
    INJECTED["process"] = inj.popen(
        ["python3", INJECTOR, INJ_IP, "10.0.0.1", str(AS)],
        stdout=open(logfile, "a"),
        stderr=subprocess.STDOUT,
    )


def stop_injector():
    process = INJECTED["process"]
    INJECTED["process"] = None
    if process is not None:
        process.terminate()
        process.wait()


def session_down(r1):
    "A check: r1's session to the injector is not Established."

    def check():
        state = neighbor(r1).get("bgpState")
        return None if state != "Established" else "the session is still Established"

    return check


def handled(r1, value, dropped_before):
    "A check: r1 shows what value does with the two UPDATEs of the injector."

    def check():
        nbr = neighbor(r1)
        af = evpn_af(nbr)
        if value == "reset-session":
            dropped = nbr.get("connectionsDropped", 0)
            if dropped <= dropped_before:
                return "no session reset: connectionsDropped %s" % dropped
            return None
        if nbr.get("bgpState") != "Established":
            return "the session is %s" % nbr.get("bgpState")
        if af.get("malformedRoutesReceived", 0) < 1:
            return "no malformed route counted: %s" % af
        accepted = af.get("acceptedPrefixCounter")
        if value == "disable-safi":
            if "receiveDisabled" not in af:
                return "the family is not disabled: %s" % af
            return None if accepted == 0 else "%s routes held" % accepted
        # SENTINEL is held in both: the first UPDATE is processed
        want = 2 if value == "withdraw-single-nlri" else 1
        return (
            None
            if accepted == want
            else "%s routes held, expected %s"
            % (
                accepted,
                want,
            )
        )

    return check


def base_instance(r1, present):
    "A check: bgpd runs the base instance (present) or none (its classic line)."

    def check():
        runs = ("router bgp %d" % AS) in r1.vtysh_cmd("show bgp state-text")
        return None if runs == present else "the base instance runs: %s" % runs

    return check


def test_the_base_instance_and_its_neighbor(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    expect(lambda: check_backend(r1), "bgpd is no backend")
    expect(handling_held(r1, "withdraw-single-nlri"), "unset before the base")


# (written value or None for unset, the value bgpd then holds)
STEPS = [
    (None, "withdraw-single-nlri"),
    ("withdraw-update", "withdraw-update"),
    ("disable-safi", "disable-safi"),
    ("reset-session", "reset-session"),
    ("withdraw-single-nlri", "withdraw-single-nlri"),
    ("withdraw-update", "withdraw-update"),
    (None, "withdraw-single-nlri"),
]


@pytest.mark.parametrize(
    "written,held",
    STEPS,
    ids=["%d-%s" % (i, s[0] or "unset") for i, s in enumerate(STEPS)],
)
def test_malformed_route_handling(tgen, written, held):
    """Each value acts on the next UPDATE; unset (never written, then
    removed) is withdraw-single-nlri."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    if written is None:
        # unset: never written (the first step makes the base instance), or removed
        if INJECTED.get("written"):
            edit_ok(r1, "remove", LEAF)
        else:
            edit_ok(r1, "merge", BGP, BASE)
    else:
        edit_ok(
            r1,
            "merge",
            BGP,
            {
                "frr-bgp:bgp": {
                    "all-instances": {"evpn-malformed-route-handling": written}
                }
            },
        )
    INJECTED["written"] = written is not None
    expect(handling_held(r1, held), "bgpd does not hold %s" % held)

    stop_injector()
    expect(session_down(r1), "the session of the last injector is still up")
    dropped = neighbor(r1).get("connectionsDropped", 0)
    start_injector(tgen)
    expect(handled(r1, held, dropped), "%s did not act" % held, count=120)
    stop_injector()
    expect(session_down(r1), "the session did not end")


def test_local_mac_without_the_base(tgen):
    """Without the base instance the action refuses as the classic
    command does."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "remove", BGP)
    expect(base_instance(r1, False), "the base instance did not end")
    for line in (LOCAL_MAC, NO_LOCAL_MAC):
        out = r1.vtysh_cmd(line)
        assert NO_BASE in out, "%s: %s" % (line, out)


def test_local_mac_vni_not_live(tgen):
    """With the base instance, a VNI that is not live is refused as the classic
    command refuses it, in both directions."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, BASE)
    expect(base_instance(r1, True), "the base instance was not made")
    for line in (LOCAL_MAC, NO_LOCAL_MAC):
        out = r1.vtysh_cmd(line)
        assert NOT_LIVE in out, "%s: %s" % (line, out)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
