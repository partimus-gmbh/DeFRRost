#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
staticd monitors a gateway of frr-static with BFD.

r1 and r2 share s1 (10.0.1.0/24, 2001:db8:1::/64) and s2 (10.0.2.0/24),
r2 and r3 share s3 (10.0.3.0/24). r2 answers r1's single-hop sessions
on both links, r3 answers a multi-hop session from 10.0.1.1. A session
goes down when its peer drops the session's packets (iptables).

A monitored next hop is installed only while its session is up. Each
leaf of bfd is set, changed on a live session and unset, multi-hop also
false, and the profile's own values change while a route names it. Two
routes over one gateway share one session, and one losing its monitoring
leaves the other's session as it is. A monitored next hop moves to
another distance on its session. A route or its l3vpn deleted ends the
session. staticd, bfdd and mgmtd restart with the monitoring in place.
A configured single-hop entry beside a monitored gateway, and a gateway
whose VRF is made after its route.

Routes whose gateways are one session agree on its settings: a commit
that would give one session two is refused and leaves the sessions as
they were, whichever route or l3vpn it changes. One link-local gateway
on two interfaces, and single hop beside multi-hop, are two sessions
and may differ.
"""

import contextlib
import json
import os
import shlex

import pytest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import config_loads_ok, datastore, edit_ok, edits_ok, edits_refused
from lib.topogen import Topogen
from lib.topolog import logger
from lib.topotest import run_and_expect

pytestmark = [pytest.mark.bfdd, pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

SERVICES = "/frr-services:services"
BFD = "/frr-bfd:bfd"
GW = "10.0.1.2"
GW2 = "10.0.2.2"
GW6 = "2001:db8:1::2"
LL = "fe80::2"
FAR = "10.0.3.3"
P1 = "192.0.2.0/24"
P2 = "198.51.100.0/24"
P3 = "203.0.113.0/24"
P6 = "2001:db8:9::/48"
# r1 reaches r3 through r2
TO_R3 = {"prefix": "10.0.3.0/24", "gateway": [{"address": GW}]}
ONE_SESSION = "one BFD session"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen(
        {"s1": ("r1", "r2"), "s2": ("r1", "r2"), "s3": ("r2", "r3")},
        request.module.__name__,
    )
    tgen.start_topology()
    for name in ("r1", "r2", "r3"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "bfd/%s/frr.conf" % name),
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
    "The l3vpn name with routes."
    entry = {"name": name, "frr-static:static-routes": {"route": list(routes)}}
    if vrf:
        entry["vrf"] = vrf
    return {"frr-services:services": {"l3vpn": [entry]}}


def set_routes(node, *routes, name="default", vrf=None):
    """The static routes of the l3vpn name become routes, in one commit."""
    path = SERVICES + "/l3vpn[name='%s']/frr-static:static-routes" % name
    edits = []
    if datastore(node, "running", path):
        edits.append(("delete", path, None))
    edits.append(("merge", SERVICES, routes_of(*routes, name=name, vrf=vrf)))
    edits_ok(node, edits)


def via(prefix, gateway, bfd=None, **settings):
    "A route over gateway, monitored with the leaves of bfd unless bfd is None."
    gw = dict(address=gateway, **settings)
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
    "bfdd's sessions to peer: their JSON, one per session."
    out = json.loads(node.vtysh_cmd("show bfd peers json") or "[]")
    return [p for p in out if p.get("peer") == peer]


def expect(what, func):
    "Poll func until it answers None, else fail with what and its answer."
    _, result = run_and_expect(func, None, count=40, wait=0.5)
    assert result is None, "%s: %s" % (what, result)


def session(node, peer, **want):
    """bfdd of node has one session to peer with the values of want: its
    JSON. status "down" is any state but up: down or init."""

    def check():
        have = sessions_to(node, peer)
        if len(have) != 1:
            return "sessions to %s: %s, want one" % (peer, have)
        wrong = {
            k: have[0].get(k)
            for k, v in want.items()
            if have[0].get(k) != v
            # a peer that hears nothing sends Down: the session is down or init
            and not (k == "status" and v == "down" and have[0].get(k) == "init")
        }
        return "session to %s has %s, want %s" % (peer, wrong, want) if wrong else None

    expect("%s: session to %s" % (node.name, peer), check)
    return sessions_to(node, peer)[0]


def no_session(node, peer):
    def check():
        have = sessions_to(node, peer)
        return "sessions to %s left: %s" % (peer, have) if have else None

    expect("%s: no session to %s" % (node.name, peer), check)


def installed(node, prefix, vrf=None):
    """The gateways zebra installed for the static route of prefix: the
    active next hops of its selected entry, sorted, [] for none. A gateway
    resolved over another route counts once: the next hops that resolve it
    are not listed."""
    fam = "ipv6" if ":" in prefix else "ip"
    cmd = "show %s route %s%s json" % (fam, "vrf %s " % vrf if vrf else "", prefix)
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
    "zebra's static route of prefix has the active gateways want ([]: no route)."

    def check():
        have = installed(node, prefix, vrf)
        return None if have == sorted(want) else "installed %s, want %s" % (have, want)

    expect("%s: route %s" % (node.name, prefix), check)


def drop(node, port=3784, iface=None, on=True):
    "node drops (on) or takes again the BFD packets of port it receives."
    spec = "-p udp --dport %d -j DROP" % port
    if iface:
        spec = "-i %s %s" % (iface, spec)
    for tool in ("iptables", "ip6tables"):
        node.cmd_raises("%s %s INPUT %s" % (tool, "-I" if on else "-D", spec))


def wait_initial_config(node, daemon):
    def check():
        out = json.loads(node.vtysh_cmd("show mgmt backend-adapter all json") or "{}")
        states = {a["name"]: a["initialConfig"] for a in out.get("adapters", [])}
        if states.get(daemon) != "sent":
            return "%s has no first configuration: %s" % (daemon, states)
        return None

    expect("%s: %s configured" % (node.name, daemon), check)


@contextlib.contextmanager
def frr_conf_with(node, yang):
    "/etc/frr/frr.conf with a YANG section of yang appended meanwhile."
    text = ["yang-config json", json.dumps(yang)]
    node.cmd_raises("cp /etc/frr/frr.conf /etc/frr/frr.conf.saved")
    node.cmd_raises(
        "printf '%%s\\n' %s >> /etc/frr/frr.conf"
        % " ".join(shlex.quote(line) for line in text)
    )
    try:
        yield
    finally:
        node.cmd_raises("mv /etc/frr/frr.conf.saved /etc/frr/frr.conf")


def monitoring_works(tgen, prefix, gateway, peer=None, iface="r2-eth0", vrf=None):
    """prefix is installed over gateway while its session is up, withdrawn
    while r2 drops the session's packets, installed again after."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    session(r1, peer or gateway, status="up")
    expect_installed(r1, prefix, [gateway], vrf)
    drop(r2, iface=iface)
    session(r1, peer or gateway, status="down")
    expect_installed(r1, prefix, [], vrf)
    drop(r2, iface=iface, on=False)
    session(r1, peer or gateway, status="up")
    expect_installed(r1, prefix, [gateway], vrf)


def reset(tgen):
    "r1 without l3vpn and frr-bfd, no session, nothing dropped."
    r1 = tgen.gears["r1"]
    if datastore(r1, "running", SERVICES):
        edit_ok(r1, "delete", SERVICES)
    if datastore(r1, "running", BFD):
        edit_ok(r1, "delete", BFD)
    for name in ("r2", "r3"):
        tgen.gears[name].run("iptables -F INPUT; ip6tables -F INPUT")
    for peer in (GW, GW2, GW6, FAR):
        no_session(r1, peer)


#
# tests
#


def test_monitored_installed_while_up(tgen):
    """A monitored gateway is installed while its session is up, withdrawn
    while it is down. Its session is single hop, without local address."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(r1, via(P1, GW, {}))
    session(r1, GW, multihop=False, status="up")
    monitoring_works(tgen, P1, GW)
    reset(tgen)


def test_ipv6_gateway(tgen):
    "An IPv6 gateway is monitored as an IPv4 one."
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(r1, via(P6, GW6, {}))
    monitoring_works(tgen, P6, GW6)
    reset(tgen)


def test_gateway_on_interface(tgen):
    "A gateway on an interface has its session on that interface."
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(
        r1,
        {
            "prefix": P1,
            "gateway-on-interface": [
                {"address": GW, "interface": "r1-eth0", "bfd": {}}
            ],
        },
    )
    session(r1, GW, interface="r1-eth0", status="up")
    monitoring_works(tgen, P1, GW)
    reset(tgen)


def test_bfd_added_and_removed(tgen):
    """bfd added to an installed gateway starts its session and monitors it.
    bfd removed while the session is down installs the gateway again and
    ends the session."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    reset(tgen)
    set_routes(r1, via(P1, GW))
    expect_installed(r1, P1, [GW])
    assert sessions_to(r1, GW) == []

    set_routes(r1, via(P1, GW, {}))
    monitoring_works(tgen, P1, GW)

    drop(r2, iface="r2-eth0")
    session(r1, GW, status="down")
    expect_installed(r1, P1, [])
    set_routes(r1, via(P1, GW))
    expect_installed(r1, P1, [GW])
    no_session(r1, GW)
    reset(tgen)


def test_profile_leaf_changed_on_a_live_session(tgen):
    """The profile set, changed and unset on a live session: the session
    takes its values and stays the same session, up, the route installed."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_profiles(r1, P={"detect-multiplier": 4}, Q={"detect-multiplier": 6})
    set_routes(r1, via(P1, GW, {}))
    first = session(r1, GW, status="up", **{"detect-multiplier": 3})
    expect_installed(r1, P1, [GW])
    for profile, mult in (("P", 4), ("Q", 6), (None, 3)):
        bfd = {"profile": profile} if profile else {}
        set_routes(r1, via(P1, GW, bfd))
        session(r1, GW, status="up", id=first["id"], **{"detect-multiplier": mult})
        expect_installed(r1, P1, [GW])
    reset(tgen)


def test_profile_values_changed_while_in_use(tgen):
    """A profile's value changed in frr-bfd while a route names it: the
    route's session takes it and stays up."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_profiles(r1, P={"detect-multiplier": 4})
    set_routes(r1, via(P1, GW, {"profile": "P"}))
    first = session(r1, GW, status="up", **{"detect-multiplier": 4})
    edit_ok(
        r1,
        "merge",
        BFD,
        {"frr-bfd:bfd": {"profile": [{"name": "P", "detect-multiplier": 7}]}},
    )
    session(r1, GW, status="up", id=first["id"], **{"detect-multiplier": 7})
    expect_installed(r1, P1, [GW])
    reset(tgen)


def test_single_hop_source_changed_on_a_live_session(tgen):
    """source-address set on a single-hop session gives it that local
    address, unset takes it away again: up and installed throughout."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(r1, via(P1, GW, {}))
    session(r1, GW, status="up")
    set_routes(r1, via(P1, GW, {"source-address": "10.0.1.1"}))
    session(r1, GW, status="up", local="10.0.1.1")
    monitoring_works(tgen, P1, GW)
    set_routes(r1, via(P1, GW, {}))
    session(r1, GW, status="up")
    expect_installed(r1, P1, [GW])
    reset(tgen)


def test_multi_hop(tgen):
    """multi-hop to a gateway two hops away: with no source the session runs
    from the address of the route to the gateway, with a source from that
    one. A source r3 does not answer takes the gateway out, unset brings it
    back. multi-hop false and unset make a single-hop session, which r3
    never answers: the gateway is out. True again: installed."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    reset(tgen)
    set_routes(r1, TO_R3, via(P2, FAR, {"multi-hop": True}))
    session(r1, FAR, multihop=True, local="10.0.1.1", status="up")
    expect_installed(r1, P2, [FAR])

    set_routes(
        r1, TO_R3, via(P2, FAR, {"multi-hop": True, "source-address": "10.0.1.1"})
    )
    session(r1, FAR, multihop=True, local="10.0.1.1", status="up")
    expect_installed(r1, P2, [FAR])

    set_routes(
        r1, TO_R3, via(P2, FAR, {"multi-hop": True, "source-address": "10.0.2.1"})
    )
    session(r1, FAR, multihop=True, local="10.0.2.1", status="down")
    expect_installed(r1, P2, [])

    set_routes(r1, TO_R3, via(P2, FAR, {"multi-hop": True}))
    session(r1, FAR, multihop=True, local="10.0.1.1", status="up")
    expect_installed(r1, P2, [FAR])

    for bfd in ({"multi-hop": False}, {}):
        set_routes(r1, TO_R3, via(P2, FAR, bfd))
        session(r1, FAR, multihop=False, status="down")
        expect_installed(r1, P2, [])

    set_routes(r1, TO_R3, via(P2, FAR, {"multi-hop": True}))
    session(r1, FAR, multihop=True, status="up")
    expect_installed(r1, P2, [FAR])
    drop(r3, port=4784)
    session(r1, FAR, multihop=True, status="down")
    expect_installed(r1, P2, [])
    drop(r3, port=4784, on=False)
    session(r1, FAR, multihop=True, status="up")
    expect_installed(r1, P2, [FAR])
    reset(tgen)


def test_two_routes_share_a_session(tgen):
    """Two routes over one gateway share one session. One of them loses its
    monitoring: the other keeps the same session, up, and is withdrawn when
    it goes down, while the first stays installed."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    reset(tgen)
    set_routes(r1, via(P1, GW, {}), via(P3, GW, {}))
    first = session(r1, GW, status="up")
    expect_installed(r1, P1, [GW])
    expect_installed(r1, P3, [GW])

    set_routes(r1, via(P1, GW), via(P3, GW, {}))
    session(r1, GW, status="up", id=first["id"])
    # three detection times later still the same session, up
    expect_installed(r1, P1, [GW])
    session(r1, GW, status="up", id=first["id"])
    expect_installed(r1, P3, [GW])

    drop(r2, iface="r2-eth0")
    session(r1, GW, status="down")
    expect_installed(r1, P3, [])
    expect_installed(r1, P1, [GW])
    drop(r2, iface="r2-eth0", on=False)
    session(r1, GW, status="up")
    expect_installed(r1, P3, [GW])
    reset(tgen)


def test_moved_to_another_distance(tgen):
    """A monitored gateway moved to distance 5 keeps its session and is
    monitored at its new distance."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(r1, via(P1, GW, {}))
    first = session(r1, GW, status="up")
    expect_installed(r1, P1, [GW])
    set_routes(r1, via(P1, GW, {}, distance=5))
    session(r1, GW, status="up", id=first["id"])
    out = json.loads(r1.vtysh_cmd("show ip route %s json" % P1))
    assert [e["distance"] for e in out[P1] if e["protocol"] == "static"] == [5], out
    monitoring_works(tgen, P1, GW)
    reset(tgen)


@pytest.mark.parametrize("what", ["route", "l3vpn"])
def test_deleted_while_up(tgen, what):
    "The route or its l3vpn deleted while the session is up ends the session."
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(r1, via(P1, GW, {}))
    session(r1, GW, status="up")
    if what == "route":
        set_routes(r1, via(P3, GW))
    else:
        edit_ok(r1, "delete", SERVICES + "/l3vpn[name='default']")
    no_session(r1, GW)
    expect_installed(r1, P1, [])
    reset(tgen)


def test_staticd_restarted(tgen):
    "staticd restarted takes its monitoring up again."
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(r1, via(P1, GW, {}))
    monitoring_works(tgen, P1, GW)
    kill_router_daemons(tgen, "r1", ["staticd"], save_config=False)
    start_router_daemons(tgen, "r1", ["staticd"])
    wait_initial_config(r1, "staticd")
    monitoring_works(tgen, P1, GW)
    reset(tgen)


def test_bfdd_restarted(tgen):
    "bfdd restarted runs the session staticd asks for again."
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(r1, via(P1, GW, {}))
    monitoring_works(tgen, P1, GW)
    r1.net.killRouterDaemons(["bfdd"])
    error = r1.net.startRouterDaemons(["bfdd"], replay_config=False)
    assert error == "", error
    wait_initial_config(r1, "bfdd")
    monitoring_works(tgen, P1, GW)
    reset(tgen)


def test_mgmtd_restarted(tgen):
    """mgmtd restarted with the same configuration: the route keeps its
    session and its monitoring."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(r1, via(P1, GW, {}))
    first = session(r1, GW, status="up")
    with frr_conf_with(r1, routes_of(via(P1, GW, {}))):
        r1.net.killRouterDaemons(["mgmtd"])
        error = r1.net.startRouterDaemons(["mgmtd"])
        assert error == "", error
        config_loads_ok(r1)
        wait_initial_config(r1, "staticd")
    session(r1, GW, status="up", id=first["id"])
    monitoring_works(tgen, P1, GW)
    reset(tgen)


def test_single_hop_entry_beside_a_monitored_gateway(tgen):
    """A configured single-hop entry with an interface to the gateway of a
    monitored route, added and deleted: the route stays monitored by a
    session that is up."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(r1, via(P1, GW, {}))
    monitoring_works(tgen, P1, GW)
    entry = {
        "frr-services:services": {
            "l3vpn": [
                {
                    "name": "default",
                    "frr-bfd:bfd": {
                        "single-hop": [{"address": GW, "interface": "r1-eth0"}]
                    },
                }
            ]
        }
    }
    edit_ok(r1, "merge", SERVICES, entry)
    logger.info("sessions to %s with the entry: %s", GW, sessions_to(r1, GW))
    monitoring_works(tgen, P1, GW)
    edit_ok(
        r1,
        "delete",
        SERVICES + "/l3vpn[name='default']/frr-bfd:bfd",
    )
    logger.info("sessions to %s without the entry: %s", GW, sessions_to(r1, GW))
    monitoring_works(tgen, P1, GW)
    reset(tgen)


def same_session(node, first, mult):
    """The check after a refused commit: bfdd of node still runs the
    session first to GW, up, with detect-multiplier mult."""

    def check():
        session(node, GW, status="up", id=first["id"], **{"detect-multiplier": mult})

    return check


def test_one_session_two_settings_in_one_commit(tgen):
    """Two routes over one gateway with two profiles in one commit are
    refused: no session starts."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_profiles(r1, P={"detect-multiplier": 4}, Q={"detect-multiplier": 6})
    edits_refused(
        r1,
        [
            (
                "merge",
                SERVICES,
                routes_of(via(P1, GW, {"profile": "P"}), via(P3, GW, {"profile": "Q"})),
            )
        ],
        ONE_SESSION,
        [SERVICES],
        lambda: sessions_to(r1, GW) == [],
    )
    reset(tgen)


def test_one_session_second_route_later(tgen):
    """A second route over a monitored gateway with another profile, in a
    later commit, is refused: the session runs on as before, the first
    route installed, the second absent."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_profiles(r1, P={"detect-multiplier": 4}, Q={"detect-multiplier": 6})
    set_routes(r1, via(P1, GW, {"profile": "P"}))
    first = session(r1, GW, status="up", **{"detect-multiplier": 4})
    expect_installed(r1, P1, [GW])
    edits_refused(
        r1,
        [("merge", SERVICES, routes_of(via(P3, GW, {"profile": "Q"})))],
        ONE_SESSION,
        [SERVICES],
        same_session(r1, first, 4),
    )
    expect_installed(r1, P1, [GW])
    expect_installed(r1, P3, [])
    reset(tgen)


def test_one_session_setting_changed_away(tgen):
    """Two routes share a session. The profile, then the source of one of
    them changed away from the other's is refused: the session runs on as
    before, both routes installed."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_profiles(r1, P={"detect-multiplier": 4}, Q={"detect-multiplier": 6})
    set_routes(r1, via(P1, GW, {"profile": "P"}), via(P3, GW, {"profile": "P"}))
    first = session(r1, GW, status="up", **{"detect-multiplier": 4})
    for bfd in ({"profile": "Q"}, {"profile": "P", "source-address": "10.0.1.1"}):
        edits_refused(
            r1,
            [("merge", SERVICES, routes_of(via(P3, GW, bfd)))],
            ONE_SESSION,
            [SERVICES],
            same_session(r1, first, 4),
        )
        expect_installed(r1, P1, [GW])
        expect_installed(r1, P3, [GW])
    reset(tgen)


def test_one_session_both_changed_in_one_commit(tgen):
    """Both routes of a session change their profile in one commit: taken,
    the session takes the new profile and stays the same session."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_profiles(r1, P={"detect-multiplier": 4}, Q={"detect-multiplier": 6})
    set_routes(r1, via(P1, GW, {"profile": "P"}), via(P3, GW, {"profile": "P"}))
    first = session(r1, GW, status="up", **{"detect-multiplier": 4})
    set_routes(r1, via(P1, GW, {"profile": "Q"}), via(P3, GW, {"profile": "Q"}))
    session(r1, GW, status="up", id=first["id"], **{"detect-multiplier": 6})
    expect_installed(r1, P1, [GW])
    expect_installed(r1, P3, [GW])
    reset(tgen)


def test_one_session_leak_from_another_l3vpn(tgen):
    """A route of another l3vpn whose gateway leaks into the VRF of a
    monitored gateway, with another profile, is refused: the session runs
    on as before."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_profiles(r1, P={"detect-multiplier": 4}, Q={"detect-multiplier": 6})
    set_routes(r1, via(P1, GW, {"profile": "P"}))
    first = session(r1, GW, status="up", **{"detect-multiplier": 4})
    leak = routes_of(
        via(P3, GW, {"profile": "Q"}, l3vpn="default"), name="T1", vrf="t1"
    )
    edits_refused(
        r1,
        [("merge", SERVICES, leak)],
        ONE_SESSION,
        [SERVICES],
        same_session(r1, first, 4),
    )
    expect_installed(r1, P1, [GW])
    reset(tgen)


def test_link_local_on_two_interfaces_two_settings(tgen):
    """One link-local gateway on two interfaces with two profiles: two
    sessions, each on its interface with its profile's values."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_profiles(r1, P={"detect-multiplier": 4}, Q={"detect-multiplier": 6})
    set_routes(
        r1,
        {
            "prefix": P6,
            "gateway-on-interface": [
                {"address": LL, "interface": "r1-eth0", "bfd": {"profile": "P"}},
                {"address": LL, "interface": "r1-eth1", "bfd": {"profile": "Q"}},
            ],
        },
    )

    def check():
        have = sorted(
            (p.get("interface"), p.get("detect-multiplier"))
            for p in sessions_to(r1, LL)
        )
        want = [("r1-eth0", 4), ("r1-eth1", 6)]
        return (
            None if have == want else "sessions to %s: %s, want %s" % (LL, have, want)
        )

    expect("r1: sessions to %s" % LL, check)
    reset(tgen)
    no_session(r1, LL)


def test_single_hop_beside_multi_hop_two_settings(tgen):
    """Single hop and multi-hop to one gateway with two profiles: two
    sessions, each with its profile's values, the single-hop one up."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_profiles(r1, P={"detect-multiplier": 4}, Q={"detect-multiplier": 6})
    set_routes(
        r1,
        via(P1, GW, {"profile": "P"}),
        via(P3, GW, {"profile": "Q", "multi-hop": True}),
    )

    def check():
        have = sorted(
            (p.get("multihop"), p.get("detect-multiplier"), p.get("status") == "up")
            for p in sessions_to(r1, GW)
        )
        # r2 answers single hop only
        want = [(False, 4, True), (True, 6, False)]
        return (
            None if have == want else "sessions to %s: %s, want %s" % (GW, have, want)
        )

    expect("r1: sessions to %s" % GW, check)
    expect_installed(r1, P1, [GW])
    reset(tgen)


def test_vrf_made_after_the_route(tgen):
    """A monitored route of an l3vpn whose VRF zebra does not know yet: no
    session and no route. Once the VRF exists (r1-eth1 in it) the session
    runs in that VRF and monitors the gateway."""
    r1 = tgen.gears["r1"]
    reset(tgen)
    set_routes(r1, via(P1, GW2, {}), name="T1", vrf="blue")
    assert sessions_to(r1, GW2) == []
    r1.cmd_raises(
        "ip link add blue type vrf table 10 && ip link set blue up && "
        "ip link set r1-eth1 master blue && ip addr replace 10.0.2.1/24 dev r1-eth1"
    )
    session(r1, GW2, vrf="blue", status="up")
    expect_installed(r1, P1, [GW2], vrf="blue")
    monitoring_works(tgen, P1, GW2, iface="r2-eth1", vrf="blue")
    reset(tgen)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
