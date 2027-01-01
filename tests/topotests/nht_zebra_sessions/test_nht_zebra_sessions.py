#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
pimd, pim6d, ospfd and ospf6d have zebra watch a next hop or a route for them.
Behind another session to zebra, or another zebra, they ask for it again.

Topology: r2 -- r1 -- r3, PIM for IPv4 and IPv6 on both links. r1 and r2 have an
NSSA between them, in which r1 originates a default route while it has one itself.

On r1, each daemon loses its sessions, and in another case zebra restarts. Then
the routes of r1 change: the way to the rendezvous point goes over the
other neighbor, and the default route goes and comes back. Each daemon follows.

zebra asks the dataplane to take a static default route out. For one of the
kernel's own there is nothing to ask: each daemon follows that one as well.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import static_model, topotest
from lib.topogen import Topogen, get_topogen
from lib.zapi_sessions import end_zapi_sessions, sessions_new, zapi_sessions

pytestmark = [
    pytest.mark.ospf6d,
    pytest.mark.ospfd,
    pytest.mark.pim6d,
    pytest.mark.pimd,
    pytest.mark.staticd,
]

DAEMONS = ["ospfd", "ospf6d", "pimd", "pim6d"]
RP = {"pimd": "10.200.0.1", "pim6d": "2001:db8:200::1"}
# the next hop behind r1-eth0 and behind r1-eth1
GATEWAYS = {
    "pimd": ("10.0.1.2", "10.0.2.3"),
    "pim6d": ("2001:db8:1::2", "2001:db8:2::3"),
}


def setup_module(mod):
    "Start the routers, and the routes of r1 that the daemons depend on"
    tgen = Topogen({"s0": ("r1", "r2"), "s1": ("r1", "r3")}, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            ["zebra"] + (DAEMONS if name != "r3" else ["pimd", "pim6d"]),
        )
    tgen.start_router()
    for daemon in RP:
        way_to_rp(daemon, 0)
    # a default route counts for a router that has external routes already
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip route add 10.201.0.0/24 via 10.0.2.3")
    r1.cmd_raises("ip route add 2001:db8:201::/64 via 2001:db8:2::3")
    wait_for(external_at_r2("ip", "10.201.0.0/24"), "r1's route by OSPFv2", count=90)
    wait_for(external_at_r2("ipv6", "2001:db8:201::/64"), "by OSPFv3", count=90)
    for daemon in ("ospfd", "ospf6d"):
        default_route(daemon, True)


def teardown_module(_mod):
    "Stop the routers"
    get_topogen().stop_topology()


def wait_for(check, what, count=60, wait=1):
    "check() is None before count tries are over."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def external_at_r2(family, prefix):
    "A check: r2 has r1's kernel route from its IGP."

    def check():
        out = get_topogen().gears["r2"].vtysh_cmd("show %s route json" % family)
        return None if json.loads(out).get(prefix) else "r2 has no %s" % prefix

    return check


def way_to_rp(daemon, place):
    "r1 reaches the rendezvous point over r1-eth<place>."
    # onlink: the kernel does not ask how it reaches the next hop, for which OSPFv3
    # has a route of its own
    get_topogen().gears["r1"].cmd_raises(
        "ip route replace %s via %s dev r1-eth%d onlink"
        % (RP[daemon], GATEWAYS[daemon][place], place)
    )


def default_route(daemon, there):
    "r1 has a static default route of the family of daemon, or has none."
    family, prefix, gateway = (
        ("ip", "0.0.0.0/0", GATEWAYS["pimd"][1])
        if daemon == "ospfd"
        else ("ipv6", "::/0", GATEWAYS["pim6d"][1])
    )
    static_model.lines_ok(
        get_topogen().gears["r1"],
        "%s%s route %s %s" % ("" if there else "no ", family, prefix, gateway),
    )


def rp_over(daemon, place):
    "A check: r1's daemon has the rendezvous point behind r1-eth<place>."

    def check():
        family = "ip" if daemon == "pimd" else "ipv6"
        out = json.loads(
            get_topogen().gears["r1"].vtysh_cmd("show %s pim rp-info json" % family)
        )
        over = [rp.get("outboundInterface") for rp in out.get(RP[daemon], [])]
        return None if over == ["r1-eth%d" % place] else "over %s" % over

    return check


def default_at_r2(daemon, there):
    "A check: r2 has r1's default route, or has it not."

    def check():
        command, prefix = (
            ("show ip route 0.0.0.0/0 json", "0.0.0.0/0")
            if daemon == "ospfd"
            else ("show ipv6 route ::/0 json", "::/0")
        )
        out = json.loads(get_topogen().gears["r2"].vtysh_cmd(command))
        protocols = [route["protocol"] for route in out.get(prefix, [])]
        want = [{"ospfd": "ospf", "ospf6d": "ospf6"}[daemon]] if there else []
        return None if protocols == want else "r2 has it by %s" % protocols

    return check


def connected(daemon, before):
    """A check: daemon has another session to zebra than before. One that pimd and
    pim6d have beside it, to look routes up, comes back with the next lookup only."""
    r1 = get_topogen().gears["r1"]
    if daemon not in RP:
        return sessions_new(r1, daemon, before)

    def check():
        now = zapi_sessions(r1, daemon)
        return None if set(now) - set(before) else "sessions %s" % now

    return check


def follows(daemon):
    "r1's routes change and change back: daemon goes along with both."
    if daemon in RP:
        for place in (1, 0):
            way_to_rp(daemon, place)
            wait_for(rp_over(daemon, place), "%s, way %d" % (daemon, place), count=20)
    else:
        for there in (False, True):
            default_route(daemon, there)
            wait_for(default_at_r2(daemon, there), "%s, %s" % (daemon, there))


@pytest.fixture(autouse=True)
def ready(request):
    """The daemon of a case, or every one, has what it is to have before the case
    begins. A case that failed for another daemon hides none."""
    params = getattr(request.node, "callspec", None)
    daemon = params.params.get("daemon") if params else None
    for daemon in [daemon] if daemon else DAEMONS:
        check = rp_over(daemon, 0) if daemon in RP else default_at_r2(daemon, True)
        wait_for(check, "%s at the begin" % daemon, count=90)


@pytest.mark.parametrize("daemon", DAEMONS)
def test_sessions_as_they_are(daemon):
    "Nothing ends: each daemon follows r1's routes."
    follows(daemon)


def rp_nowhere(daemon):
    "A check: r1's daemon has no way to the rendezvous point."

    def check():
        ways = [rp_over(daemon, place)() for place in (0, 1)]
        return None if None not in ways else "there is one"

    return check


@pytest.mark.parametrize("daemon", DAEMONS)
def test_kernels_own_default_route(daemon):
    "A default route of the kernel comes and goes, twice: daemon goes along."
    r1 = get_topogen().gears["r1"]
    ip = "ip" if daemon in ("ospfd", "pimd") else "ip -6"
    gateway = GATEWAYS["pimd" if ip == "ip" else "pim6d"][1]
    route = "default via %s dev r1-eth1 onlink" % gateway
    checks = (default_at_r2(daemon, False), default_at_r2(daemon, True))
    if daemon in RP:
        checks = (rp_nowhere(daemon), rp_over(daemon, 1))

    default_route("ospfd" if ip == "ip" else "ospf6d", False)
    if daemon in RP:
        r1.cmd_raises("%s route del %s" % (ip, RP[daemon]))
    try:
        wait_for(checks[False], "%s without a default route" % daemon)
        for _ in range(2):
            r1.cmd_raises("%s route add %s" % (ip, route))
            wait_for(checks[True], "%s, the kernel's default route" % daemon)
            r1.cmd_raises("%s route del %s" % (ip, route))
            wait_for(checks[False], "%s, it is gone" % daemon, count=20)
    finally:
        r1.cmd("%s route del %s 2>/dev/null" % (ip, route))
        default_route("ospfd" if ip == "ip" else "ospf6d", True)
        if daemon in RP:
            way_to_rp(daemon, 0)


@pytest.mark.parametrize("daemon", ["ospfd", "ospf6d"])
def test_no_external_routes_meanwhile(daemon):
    """r1 redistributes nothing for a while: it announces no default route, and the
    one that it gets itself meanwhile as soon as it redistributes again."""
    r1 = get_topogen().gears["r1"]
    config = "configure terminal\nrouter %s\n%%sredistribute kernel\nend" % (
        {"ospfd": "ospf", "ospf6d": "ospf6"}[daemon]
    )

    r1.vtysh_multicmd(config % "no ")
    wait_for(default_at_r2(daemon, False), "%s redistributes nothing" % daemon)
    r1.vtysh_multicmd(config % "")
    wait_for(default_at_r2(daemon, True), "%s redistributes again" % daemon)

    default_route(daemon, False)
    wait_for(default_at_r2(daemon, False), "%s, no default route" % daemon)
    r1.vtysh_multicmd(config % "no ")
    default_route(daemon, True)
    command = "show %s route %s json" % (
        ("ip", "0.0.0.0/0") if daemon == "ospfd" else ("ipv6", "::/0")
    )
    wait_for(
        lambda: None if "static" in r1.vtysh_cmd(command) else "none",
        "r1's default route",
    )
    r1.vtysh_multicmd(config % "")
    wait_for(default_at_r2(daemon, True), "%s, a default route by now" % daemon)


@pytest.mark.parametrize("daemon", DAEMONS)
def test_sessions_end(daemon):
    "The daemon's sessions to zebra end, nothing else does."
    r1 = get_topogen().gears["r1"]
    sessions = end_zapi_sessions(r1, daemon)
    wait_for(connected(daemon, sessions), "the sessions of %s" % daemon)
    follows(daemon)


@pytest.mark.parametrize("daemon", DAEMONS)
def test_zebra_restarts(daemon):
    "zebra ends and another one starts."
    r1 = get_topogen().gears["r1"]
    sessions = zapi_sessions(r1, daemon)
    r1.net.killRouterDaemons(["zebra"])
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "r1: starting zebra: %s" % error
    wait_for(connected(daemon, sessions), "the sessions of %s" % daemon)
    follows(daemon)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
