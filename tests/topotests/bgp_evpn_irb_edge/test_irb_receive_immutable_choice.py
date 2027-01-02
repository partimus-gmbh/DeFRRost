#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The choice among the MAC/IP routes for one address where some carry the
immutable flag (I) of the ARP/ND extended community, as
evpn/arp-nd-community/receive-immutable-flag says.

Layout and injector as in irb_receive_common.py, the addresses are in bridge
domain 200 of leaf2 (mode 1).

honor (unset at every level): the address goes to a MAC that a received route
binds with I, whatever the sequence and the static flag of the routes with
another MAC (RFC 9047 section 3.2). Among the routes of that MAC, also those
without I, the sequence decides where it is. Two such MACs are a conflict: the
order of today decides, bgpd writes one line when it begins and one when it is
over, at most ten a minute for a bridge domain, and "show bgp l2vpn evpn vni"
has it. ignore: I is not read.
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.common_config import kill_router_daemons, start_router_daemons

from irb_edge_common import (
    check_std,
    effective,
    expect,
    holds,
    set_levels,
    set_setting,
    std_routes,
    zebra_neigh,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    ESI,
    INJ_IP,
    _tgen,
    check_injected,
    check_neigh,
    check_neigh_vtep,
    check_remote_mac,
    ensure_es,
    inject,
    reload_injector,
    route,
    stop_injector,
)
from test_irb_receive_immutable import (
    I,
    MAC1,
    MAC2,
    MAC3,
    OTHER_VTEP,
    SETTING,
    check_binding,
    check_claim_refused,
    forget,
    imm_route,
    kernel_learns,
    refusals,
)

# the RD of a second peer
OTHER_RD = "10.20.1.10:%d"

# the lines of bgpd's log
BEGINS = re.compile(
    r"VNI (\d+): (\S+) has two immutable bindings, MAC (\S+) from VTEP (\S+) is used,"
    r" MAC (\S+) from VTEP (\S+) is not"
)
OVER = re.compile(
    r"VNI (\d+): (\S+) has one immutable binding at most, MAC (\S+) is used"
)
LEFT_OUT = re.compile(r"\((\d+) more not logged\)")


def both(host):
    "An IPv4 and an IPv6 address of bridge domain 200."
    return ("10.0.200.%d" % host, "2001:db8:200::%d" % host)


def plain(mac, ip, seq=0):
    "A route without I."
    return imm_route(mac, ip, flags=[0], seq=seq)


def elsewhere(r):
    "The route r from another peer."
    return dict(r, nexthop=OTHER_VTEP, rd=OTHER_RD % r["vni"])


def all_have(leaf, ips, mac):
    for ip in ips:
        res = check_binding(leaf, 200, ip, mac)
        if res:
            return res
    return None


def bgpd_log(leaf):
    return leaf.run("cat %s/bgpd.log" % leaf.gearlogdir).splitlines()


def begun(leaf, ip=None):
    found = [m for m in map(BEGINS.search, bgpd_log(leaf)) if m]
    return [m for m in found if ip in (None, m.group(2))]


def ended(leaf, ip=None):
    found = [m for m in map(OVER.search, bgpd_log(leaf)) if m]
    return [m for m in found if ip in (None, m.group(2))]


def conflicts(leaf, vni=200):
    "{address: {MAC: (VTEP, sequence, whether it is used)}} as bgpd shows them."
    out = leaf.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True)
    return {
        c["ip"]: {
            m["mac"]: (m["vtep"], m["sequence"], m["selected"]) for m in c["bindings"]
        }
        for c in out.get("immutableConflicts", [])
    }


def check_conflicts(leaf, want, vni=200):
    got = conflicts(leaf, vni)
    return None if got == want else "%s: %s, expected %s" % (leaf.name, got, want)


def check_lines(leaf, ip, n_begun, n_ended):
    got = (len(begun(leaf, ip)), len(ended(leaf, ip)))
    if got != (n_begun, n_ended):
        return "%s: %d lines of the begin and %d of the end, expected %d and %d" % (
            (ip,) + got + (n_begun, n_ended)
        )
    return None


def test_immutable_beats_a_higher_sequence():
    """MAC1 with I 1 and sequence 0, MAC2 with I 0 and sequence 5: MAC1 has the
    address in both orders. MAC2 is reachable at its peer all the time."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ips = both(121)
    bound = [imm_route(MAC1, ip) for ip in ips]
    other = [plain(MAC2, ip, seq=5) for ip in ips]
    try:
        inject(tgen, bound + [route(MAC2, vni=200, static=False)])
        expect(all_have, leaf2, ips, MAC1)
        reload_injector(tgen, bound + other)
        expect(check_injected, leaf2, 4)
        expect(check_remote_mac, leaf2, 200, MAC2, True)
        holds(all_have, leaf2, ips, MAC1, seconds=3)

        reload_injector(tgen, other)
        expect(all_have, leaf2, ips, MAC2)
        reload_injector(tgen, other + bound)
        expect(all_have, leaf2, ips, MAC1)
        assert check_remote_mac(leaf2, 200, MAC2, True) is None
        # and back when the binding goes
        reload_injector(tgen, other)
        expect(all_have, leaf2, ips, MAC2)
    finally:
        stop_injector()


def test_ignore_reads_the_sequence():
    "The same routes under ignore: MAC2 in both orders."
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ips = both(122)
    bound = [imm_route(MAC1, ip) for ip in ips]
    other = [plain(MAC2, ip, seq=5) for ip in ips]
    set_setting(leaf2, SETTING, "ignore", "bridge-domain", 200)
    try:
        inject(tgen, bound)
        expect(all_have, leaf2, ips, MAC1)
        reload_injector(tgen, bound + other)
        expect(all_have, leaf2, ips, MAC2)
        reload_injector(tgen, other)
        reload_injector(tgen, other + bound)
        expect(check_injected, leaf2, 4)
        holds(all_have, leaf2, ips, MAC2, seconds=3)
    finally:
        set_setting(leaf2, SETTING, None, "bridge-domain", 200)
        stop_injector()


def test_binding_follows_its_mac():
    """MAC1 with I 1 and sequence 0 at one peer, MAC1 with I 0 and sequence 2 at
    another, MAC2 with I 0 and sequence 3: MAC1 has the address, at the second
    peer, in both orders."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    for ip in both(123):
        routes = [
            imm_route(MAC1, ip),
            elsewhere(plain(MAC1, ip, seq=2)),
            plain(MAC2, ip, seq=3),
        ]
        try:
            for order in (routes, routes[::-1]):
                inject(tgen, order[:1])
                reload_injector(tgen, order[:2])
                expect(check_injected, leaf2, 2)
                reload_injector(tgen, order)
                expect(check_injected, leaf2, 3)
                expect(check_neigh_vtep, leaf2, 200, ip, MAC1, OTHER_VTEP)
        finally:
            stop_injector()


def test_immutable_beats_a_static_route():
    """MAC2 with the static flag, or with the Default Gateway community, and I
    0: MAC1 with I 1 has the address."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ips = both(124)
    bound = [imm_route(MAC1, ip) for ip in ips]
    try:
        for kind in ({"static": True}, {"default_gateway": True}):
            other = [dict(plain(MAC2, ip), **kind) for ip in ips]
            inject(tgen, other)
            expect(all_have, leaf2, ips, MAC2)
            reload_injector(tgen, other + bound)
            expect(all_have, leaf2, ips, MAC1)
    finally:
        stop_injector()


def test_setting_changes_with_the_routes_there():
    """Each level of the setting with honor, ignore and unset: the routes stay
    and the address changes its MAC in place each time."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ips = both(125)
    states = (
        (None, None, None),
        ("ignore", None, None),
        ("ignore", "honor", None),
        ("ignore", "honor", "ignore"),
        (None, None, "ignore"),
        (None, "ignore", None),
        (None, "ignore", "honor"),
        ("honor", "ignore", None),
        ("honor", None, None),
    )
    try:
        inject(
            tgen,
            [imm_route(MAC1, ip) for ip in ips]
            + [plain(MAC2, ip, seq=5) for ip in ips],
        )
        for state in states:
            values = dict(zip(("global", "domain", "bridge-domain"), state))
            # the bridge domain that sets it is 100 for set_levels(), 200 here
            set_levels(leaf2, SETTING, values, vni=200)
            value, _ = effective(values, default="honor")
            expect(all_have, leaf2, ips, MAC1 if value == "honor" else MAC2)
    finally:
        unset = {"global": None, "domain": None, "bridge-domain": None}
        set_levels(leaf2, SETTING, unset, vni=200)
        stop_injector()


def test_conflict_begins_and_ends():
    """MAC1 and MAC3 both with I 1: the higher sequence has the address, also
    when the loser comes second. One line when it begins, the entry in the show,
    no line for a third MAC or for another winner. One line when it is over: a
    withdrawal, an update without I, or ignore."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    gone, weaker, ignored = "10.0.200.126", "2001:db8:200::126", "10.0.200.127"
    ips = (gone, weaker, ignored)
    winner = [imm_route(MAC3, ip, seq=1) for ip in ips]
    loser = [imm_route(MAC1, ip) for ip in ips]
    two = {MAC3: (INJ_IP, 1, True), MAC1: (INJ_IP, 0, False)}
    try:
        inject(tgen, winner)
        expect(all_have, leaf2, ips, MAC3)
        assert conflicts(leaf2) == {}
        reload_injector(tgen, winner + loser)
        expect(check_conflicts, leaf2, {ip: two for ip in ips})
        for ip in ips:
            expect(check_lines, leaf2, ip, 1, 0)
            assert begun(leaf2, ip)[0].groups() == (
                "200",
                ip,
                MAC3,
                INJ_IP,
                MAC1,
                INJ_IP,
            )
        assert all_have(leaf2, ips, MAC3) is None

        # a third MAC that wins
        third = imm_route(MAC2, gone, seq=2)
        reload_injector(tgen, winner + loser + [third])
        expect(check_binding, leaf2, 200, gone, MAC2)
        expect(
            check_conflicts,
            leaf2,
            {
                gone: {
                    MAC2: (INJ_IP, 2, True),
                    MAC3: (INJ_IP, 1, False),
                    MAC1: (INJ_IP, 0, False),
                },
                weaker: two,
                ignored: two,
            },
        )
        reload_injector(tgen, winner + loser)
        expect(check_binding, leaf2, 200, gone, MAC3)
        holds(check_lines, leaf2, gone, 1, 0, seconds=3)

        reload_injector(tgen, winner + [plain(MAC1, weaker), imm_route(MAC1, ignored)])
        expect(check_conflicts, leaf2, {ignored: two})
        for ip in (gone, weaker):
            expect(check_lines, leaf2, ip, 1, 1)
            assert ended(leaf2, ip)[0].groups() == ("200", ip, MAC3)
        assert check_lines(leaf2, ignored, 1, 0) is None

        set_setting(leaf2, SETTING, "ignore", "bridge-domain", 200)
        expect(check_conflicts, leaf2, {})
        expect(check_lines, leaf2, ignored, 1, 1)
        assert all_have(leaf2, ips, MAC3) is None
    finally:
        set_setting(leaf2, SETTING, None, "bridge-domain", 200)
        stop_injector()


def test_replaced_binding_is_no_conflict():
    """A peer that withdraws its binding before it advertises the new one (RFC
    9047 section 3.2), and one whose MAC another peer has too: no line."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ip = "10.0.200.128"
    try:
        inject(tgen, [imm_route(MAC1, ip)])
        expect(check_binding, leaf2, 200, ip, MAC1)
        inject(tgen, [imm_route(MAC3, ip)])
        expect(check_binding, leaf2, 200, ip, MAC3)
        reload_injector(
            tgen, [imm_route(MAC3, ip), elsewhere(imm_route(MAC3, ip, seq=1))]
        )
        expect(check_neigh_vtep, leaf2, 200, ip, MAC3, OTHER_VTEP)
        holds(check_lines, leaf2, ip, 0, 0, seconds=3)
        assert conflicts(leaf2) == {}
    finally:
        stop_injector()


def test_immutable_on_a_shared_segment():
    """A peer of leaf2's ES 1 binds an address to MAC1 with I 1, a second one
    without a segment binds it to MAC3 with I 1 and a higher sequence. zebra gets
    the first as a sync binding, then the second, and the conflict names the VTEP
    of each."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2 = tgen.gears["leaf2"]
    ip = "10.0.100.89"
    sync = dict(imm_route(MAC1, ip, vni=100), esi=ESI[1])
    other = elsewhere(imm_route(MAC3, ip, vni=100, seq=1))
    try:
        inject(tgen, [sync])
        expect(check_neigh, leaf2, 100, ip, "local", MAC1)
        # a host does not get it: zebra refuses the claim, bgpd hears nothing
        before = refusals(leaf2, 100)
        kernel_learns(leaf2, 100, ip, MAC2)
        expect(check_claim_refused, leaf2, 100, ip, MAC2, before + 1)
        assert check_neigh(leaf2, 100, ip, "local", MAC1) is None
        reload_injector(tgen, [sync, other])
        expect(check_neigh_vtep, leaf2, 100, ip, MAC3, OTHER_VTEP)
        want = {MAC3: (OTHER_VTEP, 1, True), MAC1: (INJ_IP, 0, False)}
        expect(check_conflicts, leaf2, {ip: want}, 100)
        expect(check_lines, leaf2, ip, 1, 0)
        assert begun(leaf2, ip)[0].groups()[2:] == (MAC3, OTHER_VTEP, MAC1, INJ_IP)
    finally:
        stop_injector()


def test_choice_after_a_restart():
    """bgpd ends and starts again, then zebra: MAC1 with I 1 has the address
    against the higher sequence of MAC2 each time."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ips = both(129)
    try:
        inject(
            tgen,
            [imm_route(MAC1, ip) for ip in ips]
            + [plain(MAC2, ip, seq=5) for ip in ips],
        )
        expect(all_have, leaf2, ips, MAC1)
        for daemon in ("bgpd", "zebra"):
            kill_router_daemons(tgen, "leaf2", [daemon], save_config=False)
            start_router_daemons(tgen, "leaf2", [daemon])
            expect(check_injected, leaf2, 4, count=90)
            expect(all_have, leaf2, ips, MAC1, count=60)
            holds(all_have, leaf2, ips, MAC1, seconds=3)
    finally:
        stop_injector()


def test_conflict_lines_are_limited():
    """15 addresses at once: ten lines and 15 entries. A conflict behind the
    minute has a line that counts the five left out."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    ips = ["10.0.200.%d" % host for host in range(141, 156)]
    late = "10.0.200.156"
    pair = [imm_route(MAC1, ip) for ip in ips] + [
        imm_route(MAC3, ip, seq=1) for ip in ips
    ]
    try:
        # the lines of the tests before are of another minute
        holds(lambda: None, seconds=61)
        before = len(begun(leaf2))
        inject(tgen, pair)
        two = {MAC3: (INJ_IP, 1, True), MAC1: (INJ_IP, 0, False)}
        expect(check_conflicts, leaf2, {ip: two for ip in ips})
        holds(
            lambda: None
            if len(begun(leaf2)) == before + 10
            else "%d lines" % (len(begun(leaf2)) - before),
            seconds=61,
        )
        reload_injector(
            tgen, pair + [imm_route(MAC1, late), imm_route(MAC3, late, seq=1)]
        )
        expect(check_lines, leaf2, late, 1, 0)
        left = LEFT_OUT.search(begun(leaf2, late)[0].string)
        assert left and int(left.group(1)) == 5, begun(leaf2, late)[0].string
    finally:
        stop_injector()


def test_own_gateway_stays():
    """A peer binds leaf2's own IRB addresses, the unique and the anycast one of
    bridge domain 100 and the anycast one of 200, to MAC1 with I 1: leaf2 keeps
    advertising them, whether its routes have the community or not. leaf1 has the
    anycast ones with I too, so each claim of them is a conflict with lines: the
    cases that count lines come first."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    claims = [
        imm_route(MAC1, ip, vni=vni)
        for vni, own in std_routes("leaf2").items()
        for _, ip in own
    ]

    def send(value):
        for vni in (100, 200):
            set_setting(leaf2, "arp-nd-community/send", value, "bridge-domain", vni)

    try:
        for value in (None, "always", "none"):
            send(value)
            expect(check_std, tgen, "leaf2", only_irb=True)
            inject(tgen, claims)
            expect(check_injected, leaf2, len(claims))
            holds(check_std, tgen, "leaf2", only_irb=True, seconds=5)
            stop_injector()
    finally:
        send(None)
        stop_injector()


def test_memory_leak():
    "Run the memory leak test and display results."
    tgen = _tgen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
