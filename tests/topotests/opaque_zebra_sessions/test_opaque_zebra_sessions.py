#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
Daemons tell each other by opaque messages, which zebra hands to whoever has
registered for them. Behind another session to zebra, or another zebra, a daemon
registers again.

Topology: r1 == r2, one link of IS-IS and one of OSPF, LDP on both. On r1, isisd and
ospfd export their link state to pathd, and hear from ldpd whether LDP runs on their
link.
"""

import json
import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.md_cli import md_ok
from lib.topogen import Topogen, get_topogen
from lib.zapi_sessions import (
    Held,
    Stopped,
    end_zapi_sessions,
    sessions_new,
    zapi_sessions,
)

pytestmark = [
    pytest.mark.isisd,
    pytest.mark.ldpd,
    pytest.mark.ospfd,
    pytest.mark.pathd,
]

# what pathd calls the link state of a daemon
IMPORT = {"isisd": "isis", "ospfd": "ospfv2"}
WHOSE = ["zebra", "pathd", "the exporter"]
TED = "configure terminal\nsegment-routing\ntraffic-eng\n%s\nend"


def setup_module(mod):
    "Start the routers"
    tgen = Topogen({"s0": ("r1", "r2"), "s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for name, more in (("r1", ["pathd"]), ("r2", [])):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            ["zebra", "isisd", "ospfd", "ldpd"] + more,
        )
    tgen.start_router()


def teardown_module(_mod):
    "Stop the routers"
    get_topogen().stop_topology()


def wait_for(check, what, count=60, wait=1):
    "check() is None before count tries are over."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def subnets():
    "The prefixes in the database of r1's pathd"
    out = json.loads(
        get_topogen().gears["r1"].vtysh_cmd("show pathd ted database json")
    )
    return sorted(net["subnet-id"] for net in out.get("ted", {}).get("subnets", []))


def knows(prefix, there=True):
    "A check: r1's pathd has prefix, or has it not."

    def check():
        have = subnets()
        return None if (prefix in have) == there else "pathd has %s" % have

    return check


def configure(lines):
    "r1's pathd takes lines for its database."
    out = get_topogen().gears["r1"].vtysh_multicmd(TED % lines)
    assert "%" not in out and "nable" not in out, "%s: %s" % (lines, out)


def new_sessions(whose):
    "Another zebra on r1, or other sessions of one daemon."
    r1 = get_topogen().gears["r1"]
    daemons = ["isisd", "ospfd", "pathd", "ldpd"] if whose == "zebra" else [whose]
    before = {daemon: zapi_sessions(r1, daemon) for daemon in daemons}
    if whose == "zebra":
        r1.net.killRouterDaemons(["zebra"])
        error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
        assert error == "", "r1: starting zebra: %s" % error
    else:
        end_zapi_sessions(r1, whose)
    for daemon, sessions in before.items():
        wait_for(sessions_new(r1, daemon, sessions), "the sessions of %s" % daemon)


@pytest.mark.parametrize("whose", WHOSE)
@pytest.mark.parametrize("exporter", list(IMPORT))
def test_link_state(exporter, whose):
    """pathd goes on hearing of changes, and when it begins anew it gets all that
    the exporter has."""
    r2 = get_topogen().gears["r2"]
    begin = "mpls-te on\nmpls-te import %s" % IMPORT[exporter]
    configure("no mpls-te on\n" + begin)
    wait_for(knows("2.2.2.2/32"), "pathd at the begin", count=90)

    new_sessions(exporter if whose == "the exporter" else whose)

    # one of its own for each case
    place = list(IMPORT).index(exporter) * 3 + WHOSE.index(whose) + 1
    prefix = "10.9.0.%d/32" % place
    r2.cmd_raises("ip address add %s dev lo" % prefix)
    wait_for(knows(prefix), "a prefix that comes")
    r2.cmd_raises("ip address del %s dev lo" % prefix)
    # ospfd tells nobody of a prefix that goes out of a Router LSA
    if exporter == "isisd":
        wait_for(knows(prefix, False), "a prefix that goes")

    configure("no mpls-te on")
    configure(begin)
    wait_for(knows("2.2.2.2/32"), "pathd that begins anew")


POLICY = """configure terminal
segment-routing
traffic-eng
segment-list r2
index 10 nai adjacency 10.1.0.1 10.1.0.2
exit
policy color 1 endpoint 2.2.2.2
binding-sid 1111
candidate-path preference 100 name r2 explicit segment-list r2
end"""
NO_POLICY = """configure terminal
segment-routing
traffic-eng
no policy color 1 endpoint 2.2.2.2
no segment-list r2
end"""


def policy_active():
    "A check: r1's policy, whose label is one of the database, is in use."
    r1 = get_topogen().gears["r1"]
    out = r1.vtysh_cmd("show sr-te policy detail", daemon="pathd")
    if not re.search(r"Endpoint: 2\.2\.2\.2.*Status: Active", out, re.S):
        return out or "no policy"
    table = json.loads(r1.vtysh_cmd("show mpls table json", daemon="zebra"))
    return None if "1111" in table else "no 1111 in %s" % sorted(table)


def isisd_has(prefix, there=True, reader="r1"):
    "A check: the isisd of reader has prefix of r2, or has it not."

    def check():
        out = (
            get_topogen()
            .gears[reader]
            .vtysh_cmd("show isis database detail 0000.0000.0002.00-00", daemon="isisd")
        )
        return None if (prefix in out) == there else out

    return check


@pytest.mark.parametrize(
    "whose, last",
    [
        ("zebra", None),
        ("zebra", "isisd"),
        ("zebra", "pathd"),
        ("isisd", None),
        ("pathd", None),
    ],
)
def test_meanwhile(whose, last):
    """Prefixes come and go while nobody tells pathd. Behind it pathd has what came, whoever
    is back last. What went stays until it changes again or the database begins anew. A
    policy by labels of the database stays in use."""
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    begin = "no mpls-te on\nmpls-te on\nmpls-te import isis"
    configure(begin)
    # what a case that failed has left
    r2.cmd_raises("ip address flush dev lo to 10.9.0.0/16")
    r1.vtysh_multicmd(NO_POLICY, daemon="pathd")
    went = ["10.9.1.1/32", "10.9.1.2/32"]
    for prefix in went:
        r2.cmd_raises("ip address add %s dev lo" % prefix)
    for prefix in went:
        wait_for(knows(prefix), "pathd at the begin", count=90)
    out = r1.vtysh_multicmd(POLICY, daemon="pathd")
    assert "%" not in out, out
    wait_for(policy_active, "the policy at the begin")

    def change(reader):
        for prefix in went:
            r2.cmd_raises("ip address del %s dev lo" % prefix)
        r2.cmd_raises("ip address add 10.9.2.1/32 dev lo")
        wait_for(isisd_has("10.9.2.1/32", True, reader), "isisd with the new prefix")
        for prefix in went:
            wait_for(isisd_has(prefix, False, reader), "isisd without the old ones")

    def start_zebra():
        error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
        assert error == "", "r1: starting zebra: %s" % error

    def back(daemon):
        wait_for(sessions_new(r1, daemon, before[daemon]), "sessions of %s" % daemon)

    if whose == "zebra":
        before = {daemon: zapi_sessions(r1, daemon) for daemon in ("isisd", "pathd")}
        r1.net.killRouterDaemons(["zebra"])
        change("r1")
        if last:
            with Stopped(r1, last):
                start_zebra()
                back("pathd" if last == "isisd" else "isisd")
        else:
            start_zebra()
    else:
        with Stopped(r1, whose):
            before = {whose: end_zapi_sessions(r1, whose)}
            change("r2" if whose == "isisd" else "r1")
    for daemon in before:
        back(daemon)

    wait_for(knows("10.9.2.1/32"), "the prefix that came")
    wait_for(policy_active, "the policy behind the sessions")
    # pathd looks for the labels again 5 seconds behind the last message
    for _ in range(12):
        assert policy_active() is None, "the policy did not stay"
        topotest.sleep(1, "the policy stays")
    # an isisd that stood still can tell of the change in its new session
    if whose != "isisd":
        for prefix in went:
            assert knows(prefix)() is None, "%s went: %s" % (prefix, subnets())

    r2.cmd_raises("ip address add %s dev lo" % went[0])
    wait_for(isisd_has(went[0]), "isisd with the first one again")
    r2.cmd_raises("ip address del %s dev lo" % went[0])
    wait_for(knows(went[0], False), "the prefix that changed again")
    configure(begin)
    wait_for(knows("2.2.2.2/32"), "the database that began anew")
    wait_for(knows(went[1], False), "the prefix that is gone")

    r2.cmd_raises("ip address del 10.9.2.1/32 dev lo")
    r1.vtysh_multicmd(NO_POLICY, daemon="pathd")


FAR = """configure terminal
segment-routing
traffic-eng
segment-list far
index 10 mpls label 900000
index 20 nai adjacency 10.1.0.2 10.1.0.1
exit
policy color 2 endpoint 2.2.2.2
binding-sid 1112
candidate-path preference 100 name far explicit segment-list far
end"""
NO_FAR = """configure terminal
segment-routing
traffic-eng
no policy color 2 endpoint 2.2.2.2
no segment-list far
end"""


def far_labels():
    "What the kernel and zebra of r1 send out for the binding label of the policy"
    r1 = get_topogen().gears["r1"]
    kernel = re.findall(
        r"^1112 as (?:to )?(\S+)", r1.cmd("ip -f mpls route show"), re.M
    )
    try:
        table = json.loads(r1.vtysh_cmd("show mpls table json", daemon="zebra"))
    except ValueError:
        # no zebra to ask
        table = {}
    hops = table.get("1112", {}).get("nexthops", [])
    zebra = [hop.get("outLabelStack", hop.get("outLabel")) for hop in hops]
    return kernel, zebra


@pytest.mark.parametrize("daemons", [["isisd"], ["isisd", "zebra"]], ids="+".join)
def test_policy_without_igp(daemons):
    """isisd, or isisd and zebra, are killed and started again, and r2 says nothing for 15
    seconds. The policy leaves by a static label and needs isisd for the second one only,
    which is that of a link of r2. The kernel has it all the time, a new zebra at once.
    """
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    configure("no mpls-te on\nmpls-te on\nmpls-te import isis")
    wait_for(knows("2.2.2.2/32"), "pathd at the begin", count=90)
    if "900000" not in r1.vtysh_cmd("show mpls table json", daemon="zebra"):
        md_ok(
            r1,
            [
                "edit-config exclusive",
                "/configure router mpls static-lsp 900000 next-hop 10.1.1.2 out-label implicit-null",
                "commit",
                "exit all",
                "quit-config",
            ],
        )
    out = r1.vtysh_multicmd(FAR, daemon="pathd")
    assert "%" not in out, out
    wait_for(lambda: None if all(far_labels()) else far_labels(), "the policy")
    before = far_labels()

    def watch(seconds, fresh=False):
        "The labels stay. A fresh zebra hears of them within 5 seconds."
        begin = time.monotonic()
        while time.monotonic() - begin < seconds:
            at = time.monotonic() - begin
            kernel, zebra = far_labels()
            assert kernel == before[0], "the kernel after %.1f s" % at
            fresh = fresh and at < 5 and not zebra
            assert fresh or zebra == before[1], "zebra after %.1f s" % at
            topotest.sleep(0.2, "the policy stays")

    with Stopped(r2, "isisd"):
        r1.net.killRouterDaemons(daemons)
        error = r1.net.startRouterDaemons(daemons, replay_config=False)
        assert error == "", "r1: starting %s: %s" % (daemons, error)
        watch(15, "zebra" in daemons)
    watch(15)
    wait_for(knows("2.2.2.2/32"), "pathd behind it")
    r1.vtysh_multicmd(NO_FAR, daemon="pathd")


def test_old_session_stays():
    """pathd is killed and started again, and zebra has not seen the end of its old
    session: the new one asks for the link state as the old one did, and gets it."""
    r1 = get_topogen().gears["r1"]
    begin = "mpls-te on\nmpls-te import isis"
    configure("no mpls-te on\n" + begin)
    wait_for(knows("2.2.2.2/32"), "pathd at the begin", count=90)
    with Held(r1, "pathd"):
        r1.net.killRouterDaemons(["pathd"])
        error = r1.net.startRouterDaemons(["pathd"], replay_config=False)
        assert error == "", "r1: starting pathd: %s" % error
        wait_for(
            lambda: None if zapi_sessions(r1, "pathd") else "none", "pathd's session"
        )
        configure(begin)
        wait_for(knows("2.2.2.2/32"), "pathd with its old session there", count=20)
    for _ in range(5):
        assert knows("2.2.2.2/32")() is None, "the late end took it"
        topotest.sleep(1, "zebra sees the end")


def test_other_igp():
    "pathd takes the link state of another IGP in place of the one that it had."
    begin = "no mpls-te on\nmpls-te on\nmpls-te import %s"
    configure(begin % "ospfv2")
    wait_for(knows("10.1.1.2/32"), "the link of OSPF", count=90)
    assert knows("10.1.0.2/24", False)() is None, subnets()
    configure("mpls-te import isis")
    wait_for(knows("10.1.0.2/24"), "the link of IS-IS")


def ldp_sync(achieved, daemon="ospfd"):
    "A check: what r1's ospfd, or isisd, has of LDP on its link."
    r1 = get_topogen().gears["r1"]

    def check():
        if daemon == "ospfd":
            command = "show ip ospf mpls ldp-sync json"
            out = json.loads(r1.vtysh_cmd(command, daemon=daemon))
            state = out.get("r1-eth1", {}).get("ldpIgpSyncState", "none")
        else:
            out = r1.vtysh_cmd("show isis mpls ldp-sync interface r1-eth0")
            state = "".join(re.findall("State: (.*)", out)).strip()
        return None if (state == "Sync achieved") == achieved else out

    return check


def ldpd_in_sync():
    "A check: r1's ldpd has the labels of r2 on both links."
    out = json.loads(
        get_topogen()
        .gears["r1"]
        .vtysh_cmd("show mpls ldp igp-sync json", daemon="ldpd")
    )
    states = [link.get("state") for link in out.values()]
    return None if states == ["labelExchangeComplete"] * 2 else out


@pytest.mark.parametrize("daemon", ["ospfd", "isisd"])
def test_ldp_sync_meanwhile(daemon):
    "LDP gets in sync while the daemon has no session to zebra: it asks for it."
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(ldp_sync(True, daemon), "%s at the begin" % daemon, count=90)

    r2.net.killRouterDaemons(["ldpd"])
    wait_for(ldp_sync(False, daemon), "the LDP of r2 ends")
    with Stopped(r1, daemon):
        sessions = end_zapi_sessions(r1, daemon)
        error = r2.net.startRouterDaemons(["ldpd"])
        assert error == "", "r2: starting ldpd: %s" % error
        wait_for(ldpd_in_sync, "ldpd of r1", count=40)
    wait_for(sessions_new(r1, daemon, sessions), "the sessions of %s" % daemon)
    wait_for(ldp_sync(True, daemon), "what LDP said meanwhile")


@pytest.mark.parametrize("whose", ["zebra", "ospfd", "ldpd"])
def test_ldp_sync(whose):
    "ospfd goes on hearing whether LDP runs."
    r2 = get_topogen().gears["r2"]
    wait_for(ldp_sync(True), "ospfd at the begin", count=90)

    new_sessions(whose)
    wait_for(ldp_sync(True), "LDP behind the new sessions", count=90)

    r2.net.killRouterDaemons(["ldpd"])
    wait_for(ldp_sync(False), "the LDP of r2 ends")
    error = r2.net.startRouterDaemons(["ldpd"])
    assert error == "", "r2: starting ldpd: %s" % error
    wait_for(ldp_sync(True), "the LDP of r2 is back", count=90)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
