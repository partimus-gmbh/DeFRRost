#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
BFD of frr-static's gateways across changes of who uses a session and of
what a session is.

r1 and r2 share s1 (10.0.1.0/24) and s2 (10.0.2.0/24), r2 and r3 share
s3 (10.0.3.0/24). r2 answers r1's single-hop sessions from 10.0.1.1 on
s1 and from 10.0.2.1 on s2, r3 answers multi-hop sessions from 10.0.1.1
and 10.0.2.1.

A multi-hop gateway in a VRF gets its session in that VRF from the
address the VRF's route to it leaves by. A second route over a
multi-hop gateway with an automatic source shares the session and its
learned source, also once the first route is gone. A change of the
source or of the hop mode of a live session does not keep the old Up:
the route waits for the new session. A route deleted while its session
holds a route after Admin Down then Down leaves nothing behind that
fires later.
"""

import json
import os
import time

import pytest
from lib.mgmt_edit import (
    datastore,
    edit_ok,
    edits_ok,
    vrf_edits,
    vrf_entries,
    vrf_list_edits,
)
from lib.topogen import Topogen
from lib.topotest import run_and_expect

pytestmark = [pytest.mark.bfdd, pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

VRF = "/frr-vrf:vrf"
BFD = "/frr-bfd:bfd"
GW = "10.0.1.2"
GW2 = "10.0.2.2"
FAR = "10.0.3.3"
P1 = "192.0.2.0/24"
P2 = "198.51.100.0/24"
P3 = "203.0.113.0/24"
TO_R3 = {"prefix": "10.0.3.0/24", "gateway": [{"address": GW}]}
TO_R3_BLUE = {"prefix": "10.0.3.0/24", "gateway": [{"address": GW2}]}
MHOP = {"multi-hop": True}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen(
        {"s1": ("r1", "r2"), "s2": ("r1", "r2"), "s3": ("r2", "r3")},
        request.module.__name__,
    )
    tgen.start_topology()
    for name in ("r1", "r2", "r3"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            daemons=["zebra", "staticd", "bfdd"],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


#
# helpers
#


def routes_of(*routes, name="default", vrf=None):
    entry = {"name": name, "frr-static:static-routes": {"route": list(routes)}}
    if vrf:
        entry["linux-vrf"] = vrf
    return {"frr-vrf:vrf": [entry]}


def set_routes(node, *routes, name="default", vrf=None):
    """The static routes of the vrf entry name become routes, in one commit."""
    path = VRF + "[name='%s']/frr-static:static-routes" % name
    edits = []
    if datastore(node, "running", path):
        edits.append(("delete", path, None))
    edits.extend(vrf_edits("merge", routes_of(*routes, name=name, vrf=vrf)))
    edits_ok(node, edits)


def via(prefix, gateway, bfd=None):
    gw = {"address": gateway}
    if bfd is not None:
        gw["bfd"] = bfd
    return {"prefix": prefix, "gateway": [gw]}


def set_profiles(node, **profiles):
    "frr-bfd's profiles become profiles, name: its leaves."
    edits = []
    if datastore(node, "running", BFD):
        edits.append(("delete", BFD, None))
    if profiles:
        entries = [dict(name=n, **leaves) for n, leaves in profiles.items()]
        edits.append(("merge", BFD, {"frr-bfd:bfd": {"profile": entries}}))
    edits_ok(node, edits)


def sessions_to(node, peer):
    out = json.loads(node.vtysh_cmd("show bfd peers json") or "[]")
    return [p for p in out if p.get("peer") == peer]


def expect(what, func):
    "Poll func until it answers None, else fail with what and its answer."
    _, result = run_and_expect(func, None, count=40, wait=0.5)
    assert result is None, "%s: %s" % (what, result)


def session(node, peer, **want):
    """bfdd of node has one session to peer with the values of want.
    status "down" is any state but up."""

    def check():
        have = sessions_to(node, peer)
        if len(have) != 1:
            return "sessions to %s: %s, want one" % (peer, have)
        wrong = {
            k: have[0].get(k)
            for k, v in want.items()
            if have[0].get(k) != v
            and not (k == "status" and v == "down" and have[0].get(k) == "init")
        }
        return "session to %s has %s, want %s" % (peer, wrong, want) if wrong else None

    expect("%s: session to %s" % (node.name, peer), check)


def installed(node, prefix, vrf=None):
    """The gateways zebra installed for the static route of prefix, sorted,
    [] for none."""
    cmd = "show ip route %s%s json" % ("vrf %s " % vrf if vrf else "", prefix)
    out = json.loads(node.vtysh_cmd(cmd) or "{}")
    for entry in out.get(prefix, []):
        if entry.get("protocol") != "static" or not entry.get("selected"):
            continue
        return sorted(
            nh["ip"]
            for nh in entry.get("nexthops", [])
            if nh.get("active") and "ip" in nh and not nh.get("resolver")
        )
    return []


def expect_installed(node, prefix, want, vrf=None):
    def check():
        have = installed(node, prefix, vrf)
        return None if have == sorted(want) else "installed %s, want %s" % (have, want)

    expect("%s: route %s" % (node.name, prefix), check)


def drop(node, iface, on=True):
    "node drops (on) or takes again the BFD packets it receives on iface."
    spec = "-i %s -p udp --dport 3784 -j DROP" % iface
    node.cmd_raises("iptables %s INPUT %s" % ("-I" if on else "-D", spec))


def reset(tgen):
    "r1 without vrf entries and frr-bfd, no session, nothing dropped."
    r1 = tgen.gears["r1"]
    if datastore(r1, "running", VRF):
        edits_ok(r1, vrf_list_edits(vrf_entries(r1), []))
    if datastore(r1, "running", BFD):
        edit_ok(r1, "delete", BFD)
    for name in ("r2", "r3"):
        tgen.gears[name].run("iptables -F INPUT")
    for peer in (GW, GW2, FAR):

        def check(peer=peer):
            have = sessions_to(r1, peer)
            return "sessions to %s left: %s" % (peer, have) if have else None

        expect("r1: no session to %s" % peer, check)


#
# tests
#


def test_multi_hop_gateway_in_a_vrf(tgen):
    """A multi-hop gateway of a vrf entry in VRF blue, its source automatic:
    the session runs in blue from the address blue's route to the gateway
    leaves by, up, and the route is installed in blue."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    r1.cmd_raises(
        "ip link add blue type vrf table 10 && ip link set blue up && "
        "ip link set r1-eth1 master blue && ip addr replace 10.0.2.1/24 dev r1-eth1"
    )
    try:
        set_routes(r1, TO_R3_BLUE, via(P2, FAR, MHOP), name="T1", vrf="blue")
        session(r1, FAR, vrf="blue", multihop=True, local="10.0.2.1", status="up")
        expect_installed(r1, P2, [FAR], vrf="blue")
    finally:
        reset(tgen)
        r1.run(
            "ip link set r1-eth1 nomaster && ip link del blue && "
            "ip addr replace 10.0.2.1/24 dev r1-eth1"
        )


def test_second_user_of_a_multi_hop_gateway(tgen):
    """A second route over a multi-hop gateway with an automatic source,
    in a later commit: one session from the learned source, up. The first
    route goes: the second keeps the session, up, and stays installed."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(r1, TO_R3, via(P2, FAR, MHOP))
    session(r1, FAR, multihop=True, local="10.0.1.1", status="up")
    expect_installed(r1, P2, [FAR])

    set_routes(r1, TO_R3, via(P2, FAR, MHOP), via(P3, FAR, MHOP))
    session(r1, FAR, multihop=True, local="10.0.1.1", status="up")
    expect_installed(r1, P3, [FAR])

    set_routes(r1, TO_R3, via(P3, FAR, MHOP))
    session(r1, FAR, multihop=True, local="10.0.1.1", status="up")
    expect_installed(r1, P3, [FAR])
    expect_installed(r1, P2, [])
    reset(tgen)


@pytest.mark.parametrize(
    "new",
    [{"source-address": "10.0.1.5"}, {"multi-hop": True}],
    ids=["source", "hop-mode"],
)
def test_identity_change_does_not_keep_up(tgen, new):
    """A live single-hop session to GW gets a source or a hop mode r2 does
    not answer: the route leaves zebra and stays out while the new
    session is not up."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    r1.cmd_raises("ip addr add 10.0.1.5/24 dev r1-eth0")
    try:
        set_routes(r1, via(P1, GW, {}))
        session(r1, GW, status="up")
        expect_installed(r1, P1, [GW])
        set_routes(r1, via(P1, GW, new))
        expect_installed(r1, P1, [])
        # three detection times later still out
        time.sleep(3)
        expect_installed(r1, P1, [])
    finally:
        reset(tgen)
        r1.run("ip addr del 10.0.1.5/24 dev r1-eth0")


def test_route_deleted_inside_the_hold_down(tgen):
    """A monitored route's session goes Admin Down, then Down while r2
    hears nothing: the route is held for the hold-down. The route is
    deleted inside it: past the hold-down nothing of the route fires and
    staticd runs on."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    reset(tgen)
    r1.vtysh_cmd("debug static bfd")
    set_profiles(r1, P={"detect-multiplier": 3})
    set_routes(r1, via(P1, GW, {"profile": "P"}))
    session(r1, GW, status="up")
    expect_installed(r1, P1, [GW])

    set_profiles(r1, P={"detect-multiplier": 3, "admin-state": "disable"})
    session(r1, GW, status="shutdown")
    drop(r2, "r2-eth0")
    since = len(r1.net.getLog("log", "staticd") or "")
    set_profiles(r1, P={"detect-multiplier": 3})

    def armed():
        log = (r1.net.getLog("log", "staticd") or "")[since:]
        return None if "starting hold-down timer" in log else "no hold-down armed"

    expect("r1: hold-down after Admin Down then Down", armed)
    since = len(r1.net.getLog("log", "staticd") or "")
    edits_ok(r1, vrf_list_edits(vrf_entries(r1), []))
    expect_installed(r1, P1, [])
    # the hold-down is 5 s
    time.sleep(8)
    assert "staticd" not in r1.daemons_not_running(), "staticd stopped"
    log = (r1.net.getLog("log", "staticd") or "")[since:]
    assert "hold-down expired" not in log, "a hold-down of the deleted route fired"
    r1.vtysh_cmd("no debug static bfd")
    reset(tgen)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
