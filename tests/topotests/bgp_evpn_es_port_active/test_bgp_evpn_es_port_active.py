#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A host with one bond to two leaves, and one of them serves the whole port (RFC 9786).

Each case runs with a host that speaks LACP and with one in active-backup mode:

- The leaf that does not serve tells the host: out of sync in LACP with its link up, or
  its link is down. It stays announced, and the host sends all to the other one.
- By a change of preference and by each failure of the leaf that serves, the host uses the
  other one alone. The time without frames is measured.
- A leaf with a link that is broken behind its own sign is elected, does not get a link
  in 10 s, and gives the port back. It is announced again once its link was seen.
- One node that does not say the port mode, and the two share the VLANs without a sign.
"""

import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.evpn_segment import no_segment_ok
from lib.topogen import get_topogen
from port_active import (
    HOW,
    MEMBER,
    SEGMENT,
    VNIS,
    VTEP,
    Stream,
    configured,
    forwards,
    host_uses,
    lab,
    members,
    one_serves,
    start_daemons,
    within,
    zebra_es,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

RUN = "/var/run/frr/"
# a new forwarder waits 3 s, a link has 10 s
SOON = 30


@pytest.fixture(scope="module", params=list(HOW))
def how(request):
    "How the host is bonded."
    tgen = lab("%s_%s" % (request.module.__name__, request.param), request.param)
    yield request.param
    tgen.stop_topology()


@pytest.fixture(name="quiet")
def fixture_quiet(how):
    "leaf1 serves in front of the case, and what the case changed is as before behind it."
    within(90, lambda: one_serves("leaf1", how), "leaf1 serves the port")
    yield how
    for leaf in SEGMENT:
        node = get_topogen().gears[leaf]
        node.run("ip link set %s-eth0 up" % leaf)
        get_topogen().net["hm"].cmd("ip link set %s up" % MEMBER[leaf])
        gone = [d for d in ("zebra", "bgpd") if not signalled(leaf, d, signal.SIGCONT)]
        if gone:
            start_daemons(leaf, *gone)
        configured(leaf)


def signalled(leaf, daemon, sig):
    node = get_topogen().gears[leaf]
    return node.signal_locked_pidfile(RUN + daemon + ".pid", sig)


def lacp_state(leaf):
    "What the host has heard of the leaf in LACP."
    path = "/sys/class/net/%s/bonding_slave/ad_partner_oper_port_state" % MEMBER[leaf]
    return int(get_topogen().net["hm"].cmd("cat " + path).strip() or 0)


def link_is_up(leaf):
    path = "/sys/class/net/%s-eth1/flags" % leaf
    return bool(int(get_topogen().net[leaf].cmd("cat " + path), 16) & 1)


#
# at rest
#


def test_one_leaf_serves_the_port(quiet, record_property):
    "Both VLANs are open at leaf1 alone, and all flows take its link."
    if quiet == "lacp":
        assert lacp_state("leaf2") & 0x38 == 0, "leaf2 is in sync"
        assert link_is_up("leaf2")
    else:
        assert not link_is_up("leaf2")
    with Stream(4) as stream:
        pass
    stream.check(record_property, "at rest", 0.01, "leaf1")


def test_what_is_shown(quiet):
    node = get_topogen().gears["leaf2"]
    said = node.vtysh_cmd("show evpn es detail")
    assert "Port-active: one node serves the whole port" in said, said
    assert "Signal to the host: " in said, said
    said = node.vtysh_cmd("show bgp l2vpn evpn es detail")
    assert "Mode: single-active, port-active" in said, said


#
# the leaf that serves changes
#


def test_a_better_preference(quiet, record_property):
    "leaf2 gets it, and leaf1 its own back."
    with Stream(20) as stream:
        configured("leaf2", preference=300)
        within(SOON, lambda: one_serves("leaf2", quiet), "leaf2 serves the port")
    stream.check(record_property, "preference", 12, "leaf2")
    with Stream(20) as stream:
        configured("leaf2")
        within(SOON, lambda: one_serves("leaf1", quiet), "leaf1 serves the port")
    stream.check(record_property, "preference back", 12, "leaf1")


def cable(leaf, up):
    get_topogen().net["hm"].cmd_raises(
        "ip link set %s %s" % (MEMBER[leaf], "up" if up else "down")
    )


def test_the_link_of_the_host_breaks(quiet, record_property):
    with Stream(15) as stream:
        cable("leaf1", False)
        within(SOON, lambda: one_serves("leaf2", quiet, False), "leaf2 serves")
    stream.check(record_property, "link", 12, "leaf2")
    assert members("leaf3") == [VTEP["leaf2"]]
    with Stream(20) as stream:
        cable("leaf1", True)
        within(SOON, lambda: one_serves("leaf1", quiet), "leaf1 serves again")
    stream.check(record_property, "link back", 12, "leaf1")


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGKILL, signal.SIGSTOP])
def test_bgpd_is_gone(quiet, record_property, sig):
    "It ends, is killed or stands: leaf1 closes, and tells the host by itself."
    name = "bgpd " + signal.Signals(sig).name
    try:
        with Stream(35) as stream:
            assert signalled("leaf1", "bgpd", sig)
            within(SOON, lambda: one_serves("leaf2", quiet, False), "leaf2 serves")
            assert zebra_es("leaf1").get("hostSignal") != "none"
    finally:
        # behind the case each daemon is asked for something, before any fixture ends
        if sig == signal.SIGSTOP:
            signalled("leaf1", "bgpd", signal.SIGCONT)
    stream.check(record_property, name, 25, "leaf2")
    if sig != signal.SIGSTOP:
        start_daemons("leaf1", "bgpd")
    within(60, lambda: one_serves("leaf1", quiet), "leaf1 serves again")


def test_isolated(quiet, record_property):
    "leaf1 hears none of the others: the host leaves it."
    with Stream(35) as stream:
        get_topogen().net["leaf1"].cmd_raises("ip link set leaf1-eth0 down")
        within(SOON, lambda: one_serves("leaf2", quiet, False), "leaf2 serves")
        assert not forwards("leaf1"), zebra_es("leaf1")
    stream.check(record_property, "isolated", 25, "leaf2")
    get_topogen().net["leaf1"].cmd_raises("ip link set leaf1-eth0 up")
    within(60, lambda: one_serves("leaf1", quiet), "leaf1 serves again")


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGKILL])
def test_zebra_of_the_standby(quiet, record_property, sig):
    "It ends or is killed, and comes back: its sign stands all the time."
    name = "zebra of the standby " + signal.Signals(sig).name
    with Stream(20) as stream:
        assert signalled("leaf2", "zebra", sig)
        topotest.sleep(2, "zebra is away")
        assert host_uses() == ["leaf1"], host_uses()
        start_daemons("leaf2", "zebra")
        within(60, lambda: one_serves("leaf1", quiet), "leaf2 is back")
    stream.check(record_property, name, 0.2, "leaf1")


def test_zebra_ends_where_it_serves(quiet):
    "It closes the port and leaves the sign behind, so that the host sends nothing there."
    assert signalled("leaf1", "zebra", signal.SIGINT)
    within(SOON, lambda: None if "leaf1" not in host_uses() else "used", "the sign")
    start_daemons("leaf1", "zebra")
    within(90, lambda: one_serves("leaf1", quiet), "leaf1 serves again")


def test_both_daemons_start_as_the_one_that_serves(quiet):
    "leaf1 is the forwarder again at once: no sign is left for the rest of the start."
    for daemon in ("bgpd", "zebra"):
        assert signalled("leaf1", daemon, signal.SIGKILL)
    start_daemons("leaf1", "zebra", "bgpd")
    within(60, lambda: one_serves("leaf1", quiet), "leaf1 serves again")


def test_a_broken_link_behind_the_sign(quiet, record_property):
    """The link of leaf2 breaks while leaf1 serves. With LACP that is seen at once. A link
    that is down shows it when leaf2 is elected: it has 10 s, and leaf1 serves again."""
    cable("leaf2", False)
    if quiet == "lacp":
        gone = [VTEP["leaf1"]]
        within(5, lambda: None if members("leaf3") == gone else "there", "leaf2 leaves")
    else:
        topotest.sleep(3, "nobody can see it")
        assert zebra_es("leaf2").get("canServe"), zebra_es("leaf2")
        with Stream(35) as stream:
            configured("leaf2", preference=300)
            within(8, lambda: None if forwards("leaf2") else "closed", "it is elected")
            within(20, lambda: one_serves("leaf1", quiet, False), "leaf1 serves again")
            assert not zebra_es("leaf2").get("canServe"), zebra_es("leaf2")
            topotest.sleep(5, "leaf2 is not elected again")
            assert forwards("leaf1") == list(VNIS)
        stream.check(record_property, "broken link behind the sign", 25, "leaf1")
        configured("leaf2")
    cable("leaf2", True)
    within(SOON, lambda: one_serves("leaf1", quiet), "leaf2 is announced again")


#
# the settings
#


def shared(both=False):
    """None if the leaves share the port: no sign, each link is up. both: each of them
    forwards for a VLAN."""
    for leaf in SEGMENT:
        es = zebra_es(leaf)
        if es.get("hostSignal", "none") != "none" or not link_is_up(leaf):
            return "%s: %s" % (leaf, es)
        if "operUp" not in es.get("flags", []) or (both and len(forwards(leaf)) != 1):
            return "%s: forwards %s, %s" % (leaf, forwards(leaf), es)
    all_of = sorted(forwards("leaf1") + forwards("leaf2"))
    return None if all_of == list(VNIS) else "forwarders: %s" % all_of


@pytest.mark.parametrize("mode", ["single-active", "without the capability"])
def test_a_node_that_does_not_say_it(quiet, mode):
    "leaf2 does not say the port mode: the VLANs are shared, until it says it."
    if mode == "single-active":
        configured("leaf2", mode=mode, algorithm="modulo")
    else:
        configured("leaf2", algorithm="modulo", port_mode_capability=False)
    configured("leaf1", algorithm="modulo")
    if mode == "single-active":
        within(SOON, lambda: shared(both=True), "the leaves share the VLANs")
        assert zebra_es("leaf1").get("portShared") is True, zebra_es("leaf1")
    else:
        # leaf2 vouches for the others, and serves a VLAN here
        within(SOON, lambda: shared(both=True), "the leaves share the VLANs")
        assert zebra_es("leaf2").get("portShared") is False, zebra_es("leaf2")
    configured("leaf1")
    configured("leaf2")
    within(SOON, lambda: one_serves("leaf1", quiet), "leaf1 serves the port")


@pytest.mark.parametrize("algorithm", ["modulo", "hrw", "lowest-preference"])
def test_each_algorithm_elects_one_for_the_port(quiet, algorithm):
    for leaf in SEGMENT:
        configured(leaf, algorithm=algorithm)
    server = {"modulo": "leaf2", "hrw": None, "lowest-preference": "leaf2"}[algorithm]

    def one():
        found = [one_serves(leaf, quiet) for leaf in (server,) if server] or [
            one_serves(leaf, quiet) for leaf in SEGMENT
        ]
        return None if None in found else found

    within(SOON, one, "one leaf serves the port")


def test_not_asked_for_the_capability(quiet):
    "Neither says it or asks for it, and the preference elects one node all the same."
    for leaf in SEGMENT:
        configured(leaf, port_mode_capability=False)
    within(SOON, lambda: one_serves("leaf1", quiet), "leaf1 serves the port")
    configured("leaf2", port_mode_capability=False, preference=300)
    within(SOON, lambda: one_serves("leaf2", quiet), "leaf2 serves the port")


def test_a_segment_that_changes_its_mode(quiet):
    "To single-active and back: a link that the sign held is up as long as it is so."
    for leaf in SEGMENT:
        configured(leaf, mode="single-active")
    within(SOON, shared, "no sign")
    assert forwards("leaf1") == list(VNIS)
    for leaf in SEGMENT:
        configured(leaf)
    within(SOON, lambda: one_serves("leaf1", quiet), "leaf1 serves the port")


def test_the_segment_of_the_standby_goes_and_comes(quiet):
    "The port is as any other without it, whatever the sign was, and has it again then."

    def free():
        if not link_is_up("leaf2"):
            return "the link is held"
        if quiet == "lacp" and lacp_state("leaf2") & 0x38 != 0x38:
            return "LACP says %#x" % lacp_state("leaf2")
        return None

    assert free() is not None, "there is no sign in front of it"
    assert no_segment_ok(get_topogen().gears["leaf2"], "es1")
    within(SOON, free, "no sign without a segment")
    configured("leaf2")
    within(SOON, lambda: one_serves("leaf1", quiet), "leaf1 serves the port")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
