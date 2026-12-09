#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ttl-security on an interface neighbor of a classic bgpd takes effect on the
running session, as on a directly connected address neighbor: set, it
moves the TTL to 255 and resets the session; removed, it moves the TTL back
to 1 and resets it; a change of the hop count while it is on keeps the
session (the minimum goes onto the open socket).

r1 and r2 both run a classic bgpd (no model) on frr-two-links.conf. r1 has the
interface neighbor r1-eth0 and connects every second; r2 has r2-eth0 and
is passive, so every session is one r1 opens over the IPv6 link-local
addresses. A side with ttl-security takes only hop limit 255: where the
other side sends 1, its kernel drops the other side's segments
(TcpExtTCPMinTTLDrop grows) and the session stays down.

- r2's ttl-security hops 1: r1 is told (Cease/Other Configuration Change)
  and kept out, without a clear.
- r1's as well: the session is up.
- hops 1 given again at r1: the session stays.
- r2's removed: r1 is told and keeps r2 out (r2 sends hop limit 1 again).
- r1's removed: the session is up (r1's reset; without it r1 would wait
  in OpenSent for an OPEN that it drops).
- Through a group: r1-eth0 becomes a member of PG. r2's hops 1 keeps the
  member out (r1 is told, r2's counter grows); PG's hops 1 brings the
  session up (the member's reset; without it the member would wait for
  its hold time); PG's hops 2 (a group takes more than 1, also with a
  member on an interface) keeps the session; r2's removed keeps r2 out at
  r1; PG's removed brings it up.

Each change goes r2 first, r1 last, sets as removals. While one side
drops the other's segments, a connection r1 opened can stay half open at
r1, and only r1's own reset ends it there; a reset at r2 cannot reach r1:
- kept out by the passive r2: r2 sets the minimum on an accepted socket
  only after the accept, so r1's OPEN may pass first; r2 answers with hop
  limit 255, r1 goes Established while r2 waits in OpenConfirm for r1's
  KEEPALIVE, which it drops. A reset at r2 closes that socket, but its
  FIN waits behind data whose ACKs r2 still drops: r1 stays Established
  until its hold time (180 s).
- kept out by r1, the connector: r2 takes r1's OPEN and waits in
  OpenConfirm, r1 waits in OpenSent for r2's OPEN, which it drops. A reset
  at r2 closes its socket with r2's old hop limit 1, which r1 drops as
  well: r1 waits in OpenSent until its hold time (240 s).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import CONFIG_CHANGE, counter_grows, tcp_ext, told
from lib.topogen import Topogen
from neighbor_lib import (
    classic,
    established,
    loads_ok,
    neighbor,
    session,
    stays_up,
    wait_for,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic peer"),
]

R1_IF = "r1-eth0"
R2_IF = "r2-eth0"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2, both with a classic bgpd, two links, each on frr-two-links.conf."
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config("frr-two-links.conf", extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def r1_bgp(r1, lines):
    "Configure lines in r1's instance."
    classic(r1, "router bgp 65001\n" + lines)


def r2_bgp(r2, lines):
    "Configure lines in r2's instance."
    classic(r2, "router bgp 65002\n" + lines)


def up(tgen):
    "Both ends of the session are Established."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(established(r1, R1_IF), "r1's session is not up", count=90)
    wait_for(established(r2, R2_IF), "r2's session is not up", count=90)


def kept_out(router, name, drops):
    """A check: router's session to name is not Established and router
    dropped two more segments by their hop limit than drops."""
    grows = counter_grows(router, "TCPMinTTLDrop", drops)

    def check():
        if neighbor(router, name).get("bgpState") == "Established":
            return "%s: the session to %s is Established" % (router.name, name)
        return grows()

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)


def test_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2_bgp(
        r2,
        " no bgp ebgp-requires-policy\n"
        " neighbor %s interface remote-as external\n"
        " neighbor %s passive\n" % (R2_IF, R2_IF),
    )
    r1_bgp(
        r1,
        " no bgp ebgp-requires-policy\n"
        " neighbor %s interface remote-as external\n"
        " neighbor %s timers connect 1\n" % (R1_IF, R1_IF),
    )
    # r1's side of the session in its bgpd.log, as r2's (frr-two-links.conf)
    classic(r1, "debug bgp neighbor-events\n")
    up(tgen)


def test_r2_alone_keeps_r1_out(tgen):
    "r2's setter resets the session: r1 is told and kept out, no clear."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r1, R1_IF)
    drops = tcp_ext(r2, "TCPMinTTLDrop")
    r2_bgp(r2, " neighbor %s ttl-security hops 1\n" % R2_IF)
    wait_for(told(r1, R1_IF, before, CONFIG_CHANGE), "r1 was not told")
    wait_for(kept_out(r2, R2_IF, drops), "r2 takes r1's hop limit 1")


def test_both_sides_bring_it_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1_bgp(tgen.gears["r1"], " neighbor %s ttl-security hops 1\n" % R1_IF)
    up(tgen)


def test_the_same_hop_count_again_keeps_it(tgen):
    "On an interface neighbor the hop count is 1 (the CLI refuses more)."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    r1_bgp(r1, " neighbor %s ttl-security hops 1\n" % R1_IF)
    wait_for(stays_up(r2, R2_IF, before), "r2's session was touched")


def test_r2_s_removed_r1_keeps_r2_out(tgen):
    "r2's removal resets the session: r2's next socket sends hop limit 1."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r1, R1_IF)
    drops = tcp_ext(r1, "TCPMinTTLDrop")
    r2_bgp(r2, " no neighbor %s ttl-security hops 1\n" % R2_IF)
    wait_for(told(r1, R1_IF, before, CONFIG_CHANGE), "r1 was not told")
    wait_for(kept_out(r1, R1_IF, drops), "r1 takes r2's hop limit 1")


def test_r1_s_removed_brings_it_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1_bgp(tgen.gears["r1"], " no neighbor %s ttl-security hops 1\n" % R1_IF)
    up(tgen)


# through a group with the interface neighbor as member


def test_the_member_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1_bgp(
        r1,
        " no neighbor %s interface\n"
        " neighbor PG peer-group\n"
        " neighbor PG remote-as external\n"
        " neighbor PG timers connect 1\n"
        " neighbor %s interface peer-group PG\n" % (R1_IF, R1_IF),
    )
    up(tgen)


def test_r2_alone_keeps_the_member_out(tgen):
    "r2's setter resets the session: r1 is told and kept out."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r1, R1_IF)
    drops = tcp_ext(r2, "TCPMinTTLDrop")
    r2_bgp(r2, " neighbor %s ttl-security hops 1\n" % R2_IF)
    wait_for(told(r1, R1_IF, before, CONFIG_CHANGE), "r1 was not told")
    wait_for(kept_out(r2, R2_IF, drops), "r2 takes r1's hop limit 1")


def test_the_group_s_brings_it_up(tgen):
    """PG's setter resets its member (TTL 255, minimum 255 on the next
    socket): the session is up."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1_bgp(tgen.gears["r1"], " neighbor PG ttl-security hops 1\n")
    up(tgen)


def test_a_change_of_the_group_s_hop_count_keeps_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    r1_bgp(r1, " neighbor PG ttl-security hops 2\n")
    wait_for(stays_up(r2, R2_IF, before), "r2's session was touched")
    got = neighbor(r1, R1_IF).get("externalBgpNbrMaxHopsAway")
    assert got == 2, "r1's member shows %s hops" % got


def test_r2_s_removed_the_member_keeps_r2_out(tgen):
    "r2's removal resets the session: r1's member (hops 2) drops hop limit 1."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r1, R1_IF)
    drops = tcp_ext(r1, "TCPMinTTLDrop")
    r2_bgp(r2, " no neighbor %s ttl-security hops 1\n" % R2_IF)
    wait_for(told(r1, R1_IF, before, CONFIG_CHANGE), "r1 was not told")
    wait_for(kept_out(r1, R1_IF, drops), "r1 takes r2's hop limit 1")


def test_the_group_s_removed_brings_it_up(tgen):
    "PG's removal resets its member, which waited in OpenSent."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1_bgp(tgen.gears["r1"], " no neighbor PG ttl-security hops 2\n")
    up(tgen)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
