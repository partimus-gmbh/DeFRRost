#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
With a model bgpd (r1, bgpd --model):

- all-instances/evpn-malformed-route-handling: each value, then removed
  (back to withdraw-single-nlri), as bgpd holds it (show bgp router json,
  show bgp state-text) and as it acts on the next round of a peer
  (lib/bgp_evpn_inject.py, run on the host inj as r1's iBGP neighbor
  10.0.0.2, which r1 waits for): the RT-3 PRIOR and the RT-2s MATCH and
  KEEP (another MAC under MATCH's RD) held at r1, then PRIOR, NEW, MATCH's key in a malformed RT-2 and an RT-2
  malformed before its key ends in one UPDATE, then SENTINEL. Each value
  is written while the session is established and acts on that session:
  PRIOR, NEW and SENTINEL held and MATCH withdrawn (withdraw-single-nlri),
  SENTINEL alone (withdraw-update, PRIOR withdrawn: not ignored), KEEP
  held in both (the malformed RT-2 withdraws its own key only), no EVPN
  route of the peer and its family disabled (disable-safi), the session
  reset with a NOTIFICATION UPDATE Message Error, Optional Attribute Error
  (reset-session: r1's last code and subcode, and the injector received
  it). A session the family was disabled in, or that was reset, is
  replaced before the next value.
- `bgp local-mac`: the hidden action exists in the enable node of a
  model bgpd and refuses as the classic command does: without the base
  instance, and a setting for a VNI that is not live. A removal for such
  a VNI succeeds: it has no route to withdraw. Its positive case at a
  peer needs a live VNI and is in test_bgp_model_evpn_bridge_domains.py.

The tests run in order and each starts from the state the one before left.
"""

import os
import subprocess
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

INJECTOR = os.path.join(CWD, "../lib/bgp_evpn_inject.py")
# MATCH's and KEEP's MACs, as lib/bgp_evpn_inject.py has them
MATCH_MAC = "00:00:5e:00:53:98"
KEEP_MAC = "00:00:5e:00:53:97"
INJ_IP = "10.0.0.2"
AS = 65000
# the top of frr-bgp: the views and all-instances
TOP = "/frr-bgp:bgp"
LEAF = TOP + "/all-instances/evpn-malformed-route-handling"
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

# r1's NOTIFICATION of reset-session: UPDATE Message Error (3), Optional
# Attribute Error (9) (bgpd/bgp_packet.c), as code and subcode in hex
RESET_NOTIFICATION = "0309"

INJECTED = {"process": None, "round": 0, "fresh": True}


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


def neighbor_state(r1):
    "The state of r1's neighbor 10.0.0.2, None where bgpd did not show it."
    out = r1.vtysh_json("show bgp neighbors %s json" % INJ_IP)
    if out is None or not isinstance(out.get(INJ_IP), dict):
        return None
    return out[INJ_IP].get("bgpState")


def evpn_af(nbr):
    return nbr.get("addressFamilyInfo", {}).get("l2VpnEvpn", {})


def injector_log(tgen):
    inj = tgen.gears["inj"]
    return os.path.join(inj.logdir, "inj", "bgp_evpn_inject.log")


def log_offset(tgen):
    "The size of the injector's log: the records after it are new."
    try:
        return os.path.getsize(injector_log(tgen))
    except FileNotFoundError:
        return 0


def start_injector(tgen):
    "An injector that sends a round per line written to its input."
    logfile = injector_log(tgen)
    os.makedirs(os.path.dirname(logfile), exist_ok=True)
    INJECTED["process"] = tgen.gears["inj"].popen(
        ["python3", INJECTOR, INJ_IP, "10.0.0.1", str(AS)],
        stdin=subprocess.PIPE,
        stdout=open(logfile, "a"),
        stderr=subprocess.STDOUT,
        universal_newlines=True,
    )
    INJECTED["fresh"] = False


def stop_injector():
    process = INJECTED["process"]
    INJECTED["process"] = None
    if process is not None:
        process.terminate()
        process.wait()


def injector_runs():
    process = INJECTED["process"]
    return process is not None and process.poll() is None


def send_step(step, number):
    "The step (install, round) of the injector's round number."
    process = INJECTED["process"]
    process.stdin.write("%s %d\n" % (step, number))
    process.stdin.flush()


def session_down(r1):
    "A check: r1's session to the injector is not Established."

    def check():
        state = neighbor_state(r1)
        if state is None:
            return "bgpd did not show the neighbor"
        return None if state != "Established" else "the session is still Established"

    return check


def session_up(r1):
    "A check: r1's session to the injector is Established."

    def check():
        state = neighbor(r1).get("bgpState")
        return None if state == "Established" else "the session is %s" % state

    return check


def round_rds(r1, number, kind="multicast", mac=MATCH_MAC):
    """The RD numbers of the round number (10 * number to 10 * number + 9)
    of r1's routes of type kind of the injector, sorted. macip: the routes
    of mac only. None where the show gave no table. The show lists every RD
    of the table, also one without a route of type kind."""
    out = r1.vtysh_cmd("show bgp l2vpn evpn route type %s json" % kind, isjson=True)
    if not isinstance(out, dict) or "numPrefix" not in out:
        return None
    found = []
    for rd, entry in out.items():
        if not isinstance(entry, dict) or not rd.startswith(INJ_IP + ":"):
            continue
        prefixes = [p for p in entry if p.startswith("[")]
        if kind == "macip":
            prefixes = [p for p in prefixes if mac in p]
        if not prefixes:
            continue
        value = int(rd.split(":")[1])
        if 10 * number <= value <= 10 * number + 9:
            found.append(value)
    return sorted(found)


def installed(r1, number):
    "A check: r1 holds PRIOR, MATCH and KEEP of the round number."

    def check():
        base = 10 * number
        got = (
            round_rds(r1, number),
            round_rds(r1, number, "macip"),
            round_rds(r1, number, "macip", KEEP_MAC),
        )
        want = ([base + 1], [base + 2], [base + 2])
        return None if got == want else "round %d: RDs %s, due %s" % (number, got, want)

    return check


def handled(r1, value, number, before):
    """A check: r1 shows what value does with the round number. before: the
    neighbor's counters before the round (counters())."""

    def check():
        nbr = neighbor(r1)
        af = evpn_af(nbr)
        base = 10 * number
        if value == "reset-session":
            if nbr.get("connectionsDropped", 0) <= before["dropped"]:
                return "no session reset: %s" % nbr.get("connectionsDropped")
            got = nbr.get("lastErrorCodeSubcode")
            if got != RESET_NOTIFICATION:
                return "the last NOTIFICATION was %s" % got
            return None
        if nbr.get("bgpState") != "Established":
            return "the session is %s" % nbr.get("bgpState")
        if nbr.get("connectionsEstablished") != before["established"]:
            return "another session: %s" % nbr.get("connectionsEstablished")
        if af.get("malformedRoutesReceived", 0) <= before["malformed"]:
            return "no malformed route counted: %s" % af
        rds = round_rds(r1, number)
        macs = round_rds(r1, number, "macip")
        if rds is None or macs is None:
            return "round %d: no EVPN table at r1" % number
        if value == "disable-safi":
            if "receiveDisabled" not in af:
                return "the family is not disabled: %s" % af
            held = af.get("acceptedPrefixCounter")
            gone = held == 0 and not rds and not macs
            return None if gone else "%s routes held" % held
        want = {
            "withdraw-single-nlri": [base + 1, base + 3, base + 9],
            "withdraw-update": [base + 9],
        }[value]
        if rds != want:
            return "round %d: RDs %s, due %s" % (number, rds, want)
        # MATCH's key came malformed: withdrawn in both handlings
        if macs:
            return "round %d: MATCH held under %s" % (number, macs)
        # KEEP came in another UPDATE with another key: held in both
        keep = round_rds(r1, number, "macip", KEEP_MAC)
        if keep != [base + 2]:
            return "round %d: KEEP under %s, due %s" % (number, keep, [base + 2])
        return None

    return check


def counters(r1):
    "The neighbor's counters a round is compared with."
    nbr = neighbor(r1)
    return {
        "dropped": nbr.get("connectionsDropped", 0),
        "established": nbr.get("connectionsEstablished", 0),
        "malformed": evpn_af(nbr).get("malformedRoutesReceived", 0),
    }


def notification_logged(tgen, offset):
    "A check: the injector logged r1's NOTIFICATION after offset."

    def check():
        with open(injector_log(tgen)) as log:
            log.seek(offset)
            text = log.read()
        line = "received NOTIFICATION %s" % RESET_NOTIFICATION
        return None if line in text else "the injector logged no %s" % line

    return check


def base_instance(r1, present):
    "A check: bgpd runs the base instance (present) or none (its classic line)."

    def check():
        status, out, err = r1.net.cmd_status(
            "vtysh -d bgpd -c 'show bgp state-text'", warn=False
        )
        if status != 0:
            return "bgpd did not show its state: %s %s" % (out, err)
        runs = ("router bgp %d" % AS) in out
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
    """Each value, written while the session is established, acts on the
    next round of that session; unset (never written, then removed) is
    withdraw-single-nlri."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    first = written is None and not INJECTED.get("written")
    if first:
        # the BGP of l3vpn default with the neighbor, the value never written
        edit_ok(r1, "merge", BGP, BASE)
    # a session where the family was disabled or that was reset is replaced
    if INJECTED["fresh"] or not injector_runs():
        stop_injector()
        expect(session_down(r1), "the session of the last injector is still up")
        start_injector(tgen)
    expect(session_up(r1), "the injector's session is not up", count=120)
    before = counters(r1)
    if not first:
        if written is None:
            edit_ok(r1, "remove", LEAF)
        else:
            edit_ok(
                r1,
                "merge",
                TOP,
                {
                    "frr-bgp:bgp": {
                        "all-instances": {"evpn-malformed-route-handling": written}
                    }
                },
            )
    INJECTED["written"] = written is not None
    expect(handling_held(r1, held), "bgpd does not hold %s" % held)
    assert neighbor(r1).get("bgpState") == "Established", "the edit ended the session"

    offset = log_offset(tgen)
    INJECTED["round"] += 1
    number = INJECTED["round"]
    send_step("install", number)
    expect(installed(r1, number), "PRIOR and MATCH are not held", count=120)
    send_step("round", number)
    expect(handled(r1, held, number, before), "%s did not act" % held, count=120)
    if held == "reset-session":
        expect(notification_logged(tgen, offset), "no NOTIFICATION at the injector")
    if held in ("disable-safi", "reset-session"):
        INJECTED["fresh"] = True


def test_local_mac_without_the_base(tgen):
    """Without the base instance the action refuses as the classic
    command does."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edits_ok(r1, [("remove", BGP, None), ("remove", TOP, None)])
    expect(base_instance(r1, False), "the base instance did not end")
    for line in (LOCAL_MAC, NO_LOCAL_MAC):
        out = r1.vtysh_cmd(line)
        assert NO_BASE in out, "%s: %s" % (line, out)


def test_local_mac_vni_not_live(tgen):
    """With the base instance, a setting for a VNI that is not live is
    refused as the classic command refuses it, its removal succeeds."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, BASE)
    expect(base_instance(r1, True), "the base instance was not made")
    out = r1.vtysh_cmd(LOCAL_MAC)
    assert NOT_LIVE in out, "%s: %s" % (LOCAL_MAC, out)
    out = r1.vtysh_cmd(NO_LOCAL_MAC)
    assert "%" not in out and NOT_LIVE not in out, "%s: %s" % (NO_LOCAL_MAC, out)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
