#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The transport leaves that an interface neighbor of the model
 takes: remote-port, tcp-mss, shutdown-on-high-rtt and
ttl-security-hops 1, seen at r2. r1 (bgpd --model) has the
interface neighbor r1-eth0 in group G; r2 has the interface neighbor
r2-eth0, listens on port 1179 only (bgpd -p 1179) and is passive, so
every session is one r1 opens over the IPv6 link-local addresses, to the
port it resolves. A passive r2 holds no half-open connection of its own
where a step keeps r1 out.

- remote-port: G's 1179 brings the session up, r2 sees its local port
  1179; the neighbor's own other port keeps the running session (bgpd
  uses the port at the next connection), and so does its removal; G's
  port removed tells r2 once and r1 goes to 179, where nobody listens;
  G's port again brings it up.
- tcp-mss: no session action; r1's next connection carries it, r2's
  socket syncs to at most 500; removed, the next one syncs above.
- shutdown-on-high-rtt: G's threshold of 10 ms and the neighbor's count
  1; netem delays what r2 sends by 30 ms: r1 shuts the session down (last
  reset 35, PEER_DOWN_RTT_SHUTDOWN) and r2 is told the reason; without
  the delay a change of the count brings it back.
  Both ends then go back to the default timers.
- ttl-security-hops 1: r2 runs ttl-security hops 1 (takes only TTL 255);
  its setter resets the session as on an address neighbor. Without it at
  r1, r1 sends with hop limit 1 and r2's kernel drops r1's segments
  (TcpExtTCPMinTTLDrop of r2 grows); G's 1 brings the session up; the
  neighbor's own 1 under G's and G's removed under the neighbor's keep it
  (each commit from a settled session: both ends Established, r2's up for
  2 seconds); the neighbor's removed keeps r1 out again.
- r1's bgpd logs no setter of the model that refused.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import (
    CONFIG_CHANGE,
    back_up,
    counter_grows,
    setters_refused,
    start_two_links,
    talks,
    tcp_ext,
    told,
)
from neighbor_lib import (
    INSTANCE,
    backend,
    commit,
    established,
    loads_ok,
    neighbor,
    not_established,
    remove,
    session,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PORT = 1179
R1_IF = "r1-eth0"
R2_IF = "r2-eth0"
IFACE = "/interface-neighbor[interface='%s']" % R1_IF
GROUP = "/group[name='G']"
# PEER_DOWN_RTT_SHUTDOWN, bgpd/bgpd.h
RTT_SHUTDOWN = 35
# the text of the trip, bgp_keepalive_receive() in bgpd/bgp_packet.c
REASON = "shutdown due to high round-trip-time"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 (bgpd --model) and r2 (bgpd --model on port 1179), two links."
    tgen = start_two_links(request, r2_bgpd=("bgpd", "--model -p %d" % PORT))
    yield tgen
    tgen.stop_topology()


def own(**leaves):
    "The data of r1's interface neighbor with leaves."
    entry = {"interface": R1_IF}
    entry.update(leaves)
    return {"interface-neighbor": [entry]}


def group(**leaves):
    "The data of G with leaves."
    entry = {"name": "G"}
    entry.update(leaves)
    return {"group": [entry]}


def settled(r1, r2, by_ms=2000):
    """A check: both ends are Established and r2's session has been up for
    by_ms at least, so that what replaces it later is not the end of an
    earlier step (a connection still being opened or given up)."""

    def check():
        for router, name in ((r1, R1_IF), (r2, R2_IF)):
            state = neighbor(router, name).get("bgpState")
            if state != "Established":
                return "%s: the session to %s is %s" % (router.name, name, state)
        up = session(r2, R2_IF)["up"]
        return None if up >= by_ms else "r2's session is up for %s ms only" % up

    return check


def untouched(r1, r2, data=None, path=None):
    """From a settled session (settled()), commit data (or remove path) at
    r1: r2's session stays."""
    wait_for(settled(r1, r2), "the session did not settle before the commit")
    before = session(r2, R2_IF)
    if data is not None:
        commit(r1, data)
    else:
        remove(r1, path)
    wait_for(stays_up(r2, R2_IF, before), "r2's session was touched")


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


# remote-port


def test_the_group_port_reaches_r2(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(
        r2,
        {
            "autonomous-system": 65002,
            "ebgp-requires-policy": False,
            "interface-neighbor": [
                {
                    "interface": R2_IF,
                    "remote-as": "external",
                    "transport": {"passive-mode": True},
                }
            ],
        },
    )
    tree = dict(INSTANCE)
    tree["group"] = [
        {
            "name": "G",
            "remote-as": "external",
            "timers": {"connect-retry": 1},
            "transport": {"remote-port": PORT},
        }
    ]
    tree["interface-neighbor"] = [{"interface": R1_IF, "group": "G"}]
    commit(r1, tree)
    wait_for(talks(r2, R2_IF, True), "r2 was never reached on its port", count=90)
    assert neighbor(r2, R2_IF).get("portLocal") == PORT, neighbor(r2, R2_IF)


def test_a_new_port_keeps_the_running_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    untouched(r1, r2, own(transport={"remote-port": 2179}))
    untouched(r1, r2, path=IFACE + "/transport/remote-port")


def test_without_a_port_r1_goes_to_179(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    remove(r1, GROUP + "/transport/remote-port")
    wait_for(told(r2, R2_IF, before, CONFIG_CHANGE), "r2 was not told once")
    wait_for(not_established(r2, R2_IF), "r2 is up without the port")
    commit(r1, group(transport={"remote-port": PORT}))
    wait_for(established(r2, R2_IF), "G's port did not bring the session back")
    assert neighbor(r2, R2_IF).get("portLocal") == PORT, neighbor(r2, R2_IF)


# tcp-mss


def mss_synced(r2, low, high):
    "A check: r2's socket to r1 synced a TCP MSS from low to high."

    def check():
        got = neighbor(r2, R2_IF).get("bgpTcpMssSynced", 0)
        return None if low <= got <= high else "r2 synced an MSS of %s" % got

    return check


def test_tcp_mss_at_the_next_connection(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    untouched(r1, r2, own(transport={"tcp-mss": 500}))
    r1.vtysh_cmd("clear bgp %s" % R1_IF)
    wait_for(established(r2, R2_IF), "r2 did not come back")
    wait_for(mss_synced(r2, 1, 500), "r2 did not take r1's MSS")
    untouched(r1, r2, path=IFACE + "/transport/tcp-mss")
    r1.vtysh_cmd("clear bgp %s" % R1_IF)
    wait_for(established(r2, R2_IF), "r2 did not come back")
    wait_for(mss_synced(r2, 501, 65535), "r2 kept r1's MSS of 500")


# shutdown-on-high-rtt


def tripped(r1):
    "A check: r1's session to r2 is down by the RTT trip."

    def check():
        got = neighbor(r1, R1_IF)
        if got.get("bgpState") == "Established":
            return "r1's session to r2 is still up"
        if got.get("lastResetCode") != RTT_SHUTDOWN:
            return "r1's last reset is %s" % got.get("lastResetCode")
        return None

    return check


def test_the_rtt_trip(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(
        r2,
        {
            "interface-neighbor": [
                {"interface": R2_IF, "timers": {"keepalive": 1, "holdtime": 3}}
            ]
        },
    )
    commit(
        r1,
        group(
            timers={"keepalive": 1, "holdtime": 3},
            **{"shutdown-on-high-rtt": {"threshold": 10}}
        ),
    )
    commit(r1, own(**{"shutdown-on-high-rtt": {"count": 1}}))
    # the timers hold from the next session on: a KEEPALIVE every second
    before = session(r2, R2_IF)
    r1.vtysh_cmd("clear bgp %s" % R1_IF)
    wait_for(back_up(r2, R2_IF, before), "r2 is not up with the new timers", count=90)
    r2.cmd_raises("tc qdisc add dev %s root netem delay 30ms" % R2_IF)
    try:
        wait_for(tripped(r1), "r1 never tripped")

        def told_reason():
            got = neighbor(r2, R2_IF).get("lastShutdownDescription", "")
            return None if got.startswith(REASON) else "r2 was told: %r" % got

        wait_for(told_reason, "r2 never got the reason")
    finally:
        r2.cmd_raises("tc qdisc del dev %s root" % R2_IF)


def test_a_change_of_the_count_releases_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, own(**{"shutdown-on-high-rtt": {"count": 3}}))
    wait_for(established(r2, R2_IF), "the change of the count did not start it")
    wait_for(established(r1, R1_IF), "r1's session is not up")
    # no trip in what follows
    remove(r1, GROUP + "/shutdown-on-high-rtt")
    remove(r1, IFACE + "/shutdown-on-high-rtt")
    wait_for(established(r2, R2_IF), "r2's session is down")


def test_the_timers_back_to_their_defaults(tgen):
    """The timers of 1 and 3 seconds were for the trip: a hold time of 3
    seconds expires where the runner is loaded (bgpd's events late by
    seconds) and replaces a session that a later case requires to stay.
    Both ends back to the defaults, in force from the next session on."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    remove(r2, "/interface-neighbor[interface='%s']/timers" % R2_IF)
    # G keeps its connect-retry of 1: r1 keeps connecting where r2 drops it
    remove(r1, GROUP + "/timers/holdtime")
    remove(r1, GROUP + "/timers/keepalive")
    before = session(r2, R2_IF)
    r1.vtysh_cmd("clear bgp %s" % R1_IF)
    wait_for(
        back_up(r2, R2_IF, before), "r2 is not up with the default timers", count=90
    )
    got = neighbor(r2, R2_IF)
    assert got.get("bgpTimerHoldTimeMsecs") == 180000, got


# ttl-security-hops 1


def kept_out(r2, drops):
    """A check: r2's session to r1 is not Established and r2 dropped two
    more of r1's segments by their TTL than drops (r1 keeps connecting)."""
    grows = counter_grows(r2, "TCPMinTTLDrop", drops)

    def check():
        if neighbor(r2, R2_IF).get("bgpState") == "Established":
            return "r2's session to r1 is Established"
        return grows()

    return check


def test_r2_takes_only_ttl_255(tgen):
    """r2's first ttl-security on an interface neighbor resets its session
    without a clear, as on an address neighbor (peer_gtsm_hops_write(),
    bgpd/bgpd.c): r2's next accepted socket has the minimum hop limit 255,
    r1's hop limit 1 (peer->ttl, bgp_set_socket_ttl()) is dropped."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    drops = tcp_ext(r2, "TCPMinTTLDrop")
    commit(r2, {"interface-neighbor": [{"interface": R2_IF, "ttl-security-hops": 1}]})
    wait_for(kept_out(r2, drops), "r2 takes r1's hop limit 1")


def test_ttl_security_of_the_group(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, group(**{"ttl-security-hops": 1}))
    wait_for(talks(r2, R2_IF, True), "r2 did not come up under G's 1", count=90)


def test_the_neighbor_s_own_1_and_the_group_s_removed_keep_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    untouched(r1, r2, own(**{"ttl-security-hops": 1}))
    untouched(r1, r2, path=GROUP + "/ttl-security-hops")


def test_the_neighbor_s_removed_r1_is_kept_out(tgen):
    """The removal resets the session (ttl_plan(),
    bgpd/bgp_model_neighbor.c, as peer_gtsm_hops_write() in bgpd/bgpd.c):
    r1's next socket sends hop limit 1 again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    drops = tcp_ext(r2, "TCPMinTTLDrop")
    remove(r1, IFACE + "/ttl-security-hops")
    wait_for(kept_out(r2, drops), "r1 sends with TTL 255 without ttl-security")


def test_no_setter_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    lines = setters_refused(tgen.gears["r1"])
    assert lines == [], lines
