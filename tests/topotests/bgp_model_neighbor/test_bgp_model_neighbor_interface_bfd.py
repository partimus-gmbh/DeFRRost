#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
BFD of an interface neighbor of the model, seen at
r2's bfdd. r1 (bgpd --model) has the interface neighbor r1-eth0 in
peer-group G, r2 (classic) the interface neighbor r2-eth0 with `neighbor
r2-eth0 bfd`; both run bfdd. The session runs over the IPv6 link-local
addresses, so the BFD session does as well: r2's BFD peer is r1's
link-local address on r1-eth0.

The steps of test_bgp_model_neighbor_bfd on the interface neighbor:

- G enables BFD with the profile "slow" of r1's bfdd, the neighbor's own
  enabled false: no BFD session;
- the neighbor's false removed: r2 sees the session up with the profile's
  multiplier (7), and the BGP session stays (its uptime grows);
- each option alone (the neighbor's multiplier over the profile, G's
  receive interval, the neighbor's transmit interval): r1's bgpd hands it
  to bfdd (peerBfdInfo), r2 sees it as the remote value of the same BFD
  session (its discriminators stay), the BGP session stays;
- G disables it: no BFD session;
- the neighbor enables it under G's false: a new BFD session with every
  option as it resolves;
- enabled unset everywhere: no BFD session, the BGP session up;
- wait-for-bfd-up: with r2's BFD off r1 holds the session after a reset,
  without it the session comes up.

The detect times are those of test_bgp_model_neighbor_bfd (SLOW_PROFILE
there): a stall of a bfdd longer than 4 to 7 s fails the steps that keep
the BGP session.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import link_local, setters_refused, start_two_links, talks
from neighbor_lib import (
    INSTANCE,
    backend,
    classic,
    commit,
    established,
    loads_ok,
    neighbor,
    remove,
    session,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.bfdd]

R1_IF = "r1-eth0"
R2_IF = "r2-eth0"
IFACE = "/interface-neighbor[interface='%s']" % R1_IF
GROUP = "/peer-group[name='G']"
SLOW = 7
SLOW_PROFILE = (
    "bfd\n profile slow\n  detect-multiplier %d\n"
    "  receive-interval 1000\n  transmit-interval 1000\n" % SLOW
)
CALM_PROFILE = "bfd\n profile calm\n  detect-multiplier 5\n"
MULTIPLIER, RX, TX = 4, 1200, 1500


@pytest.fixture(scope="module")
def tgen(request):
    "r1 (bgpd --model) and r2 (classic), both with bfdd, two links."
    tgen = start_two_links(request, others=["bfdd"])
    yield tgen
    tgen.stop_topology()


def address_of(router, ifname):
    "router's link-local address on ifname, once it is usable."
    found = {}

    def check():
        found["addr"] = link_local(router, ifname)
        return None if found["addr"] else "%s has no link-local address" % router.name

    wait_for(check, "%s has no link-local address on %s" % (router.name, ifname))
    return found["addr"]


def bfd_peer(router, address):
    "router's bfdd session to address (show bfd peers json), {} if none."
    for peer in json.loads(router.vtysh_cmd("show bfd peers json")):
        if peer.get("peer") == address:
            return peer
    return {}


def present(r1, r2, **remote):
    """A check: r2's bfdd sees its session to r1's link-local address up,
    with each value of remote (remote_detect_multiplier=7 as
    remote-detect-multiplier 7)."""
    lla = address_of(r1, R1_IF)

    def check():
        got = bfd_peer(r2, lla)
        if got.get("status") != "up":
            return "r2's BFD peer r1 is %s" % got.get("status")
        for name, value in remote.items():
            key = name.replace("_", "-")
            if got.get(key) != value:
                return "r2 sees %s %s, not %s" % (key, got.get(key), value)
        return None

    return check


def same_bfd(r1, r2, before):
    "A check: r2's BFD peer r1 is the session of before, up."
    lla = address_of(r1, R1_IF)

    def check():
        got = bfd_peer(r2, lla)
        if got.get("status") != "up":
            return "r2's BFD peer r1 is %s" % got.get("status")
        ids = (got.get("id"), got.get("remote-id"))
        if ids != (before.get("id"), before.get("remote-id")):
            return "r1's BFD session was made again: %s -> %s" % (
                (before.get("id"), before.get("remote-id")),
                ids,
            )
        return None

    return check


def handed(r1, **wanted):
    "A check: r1's bgpd runs its BFD session to r2 with each value of wanted."

    def check():
        got = neighbor(r1, R1_IF).get("peerBfdInfo", {})
        for name, value in wanted.items():
            if got.get(name) != value:
                return "r1's bgpd hands bfdd %s %s, not %s" % (
                    name,
                    got.get(name),
                    value,
                )
        return None

    return check


def absent(r1, r2):
    "A check: r1's bfdd has no session to r2, and r2's bfdd sees none up."
    lla1, lla2 = address_of(r1, R1_IF), address_of(r2, R2_IF)

    def check():
        if bfd_peer(r1, lla2):
            return "r1's bfdd has a session to r2: %s" % bfd_peer(r1, lla2)
        if bfd_peer(r2, lla1).get("status") == "up":
            return "r2's BFD peer r1 is up"
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_enabled_false_under_the_group_profile(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(r1, SLOW_PROFILE)
    classic(r2, CALM_PROFILE)
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s interface remote-as external\n"
        " neighbor %s timers connect 1\n"
        " neighbor %s bfd\n"
        " neighbor %s bfd profile calm\n" % (R2_IF, R2_IF, R2_IF, R2_IF),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["peer-group"] = [
        {
            "name": "G",
            "remote-as": "external",
            "bfd": {"enabled": True, "profile": "slow"},
        }
    ]
    tree["interface-neighbor"] = [
        {"interface": R1_IF, "peer-group": "G", "bfd": {"enabled": False}}
    ]
    commit(r1, tree)
    wait_for(talks(r2, R2_IF, True), "r2 never reached r1", count=90)
    wait_for(absent(r1, r2), "r1 runs BFD for a neighbor with enabled false")


def test_the_group_enables_it_with_its_profile(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    remove(r1, IFACE + "/bfd/enabled")
    wait_for(
        present(r1, r2, remote_detect_multiplier=SLOW), "no BFD with G's profile at r2"
    )
    wait_for(stays_up(r2, R2_IF, before), "enabling BFD reset the BGP session")


def test_each_option_alone(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    bfd_before = bfd_peer(r2, address_of(r1, R1_IF))
    commit(
        r1,
        {
            "interface-neighbor": [
                {"interface": R1_IF, "bfd": {"detect-multiplier": MULTIPLIER}}
            ]
        },
    )
    wait_for(
        handed(r1, detectMultiplier=MULTIPLIER, profile="slow"),
        "the multiplier did not reach r1's BFD session",
    )
    wait_for(
        present(r1, r2, remote_detect_multiplier=MULTIPLIER),
        "the multiplier did not reach r2",
    )
    commit(r1, {"peer-group": [{"name": "G", "bfd": {"receive-interval": RX}}]})
    wait_for(
        handed(r1, detectMultiplier=MULTIPLIER, rxMinInterval=RX),
        "G's interval did not reach r1's BFD session",
    )
    wait_for(
        present(
            r1, r2, remote_detect_multiplier=MULTIPLIER, remote_receive_interval=RX
        ),
        "G's interval did not reach r2",
    )
    commit(
        r1,
        {
            "interface-neighbor": [
                {"interface": R1_IF, "bfd": {"transmit-interval": TX}}
            ]
        },
    )
    wait_for(
        handed(r1, detectMultiplier=MULTIPLIER, rxMinInterval=RX, txMinInterval=TX),
        "the transmit interval did not reach r1's BFD session",
    )
    wait_for(
        present(
            r1,
            r2,
            remote_detect_multiplier=MULTIPLIER,
            remote_receive_interval=RX,
            remote_transmit_interval=TX,
        ),
        "the transmit interval did not reach r2",
    )
    wait_for(same_bfd(r1, r2, bfd_before), "r2's BFD session to r1 restarted")
    wait_for(stays_up(r2, R2_IF, before), "a BFD option reset the BGP session")
    wait_for(talks(r2, R2_IF, True), "r2 lost extended next hop")


def test_the_group_disables_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"peer-group": [{"name": "G", "bfd": {"enabled": False}}]})
    wait_for(absent(r1, r2), "BFD stayed under G's enabled false")


def test_the_neighbor_enables_it_under_the_disabled_group(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"interface-neighbor": [{"interface": R1_IF, "bfd": {"enabled": True}}]})
    wait_for(
        present(
            r1,
            r2,
            remote_detect_multiplier=MULTIPLIER,
            remote_receive_interval=RX,
            remote_transmit_interval=TX,
        ),
        "the neighbor's own enabled brought no BFD with its options",
    )


def test_unset_everywhere_is_off(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    remove(r1, GROUP + "/bfd/enabled")
    remove(r1, IFACE + "/bfd/enabled")
    wait_for(absent(r1, r2), "BFD stayed with enabled unset everywhere")
    wait_for(established(r2, R2_IF), "the BGP session is down")


def test_wait_for_bfd_up_holds_the_session(tgen):
    """r2 stops BFD. With wait-for-bfd-up r1 holds every connection while
    its BFD session is down; without it the session comes up."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    lla2 = address_of(r2, R2_IF)
    classic(r2, "router bgp 65002\n no neighbor %s bfd\n" % R2_IF)
    commit(
        r1,
        {
            "interface-neighbor": [
                {
                    "interface": R1_IF,
                    "bfd": {
                        "enabled": True,
                        "wait-for-bfd-up": True,
                        "wait-for-bfd-up-time": 600,
                    },
                }
            ]
        },
    )
    r1.vtysh_cmd("clear bgp %s" % R1_IF)

    def held():
        if neighbor(r1, R1_IF).get("bgpState") == "Established":
            return "r1's session to r2 is Established"
        if bfd_peer(r1, lla2).get("status") == "up":
            return "r1's BFD session to r2 is up"
        if not bfd_peer(r1, lla2):
            return "r1's bfdd has no session to r2"
        return None

    wait_for(held, "r1 did not hold the session for BFD")
    assert established(r2, R2_IF)() is not None
    remove(r1, IFACE + "/bfd/wait-for-bfd-up")
    wait_for(established(r2, R2_IF), "without wait-for-bfd-up the session stayed down")


def test_no_setter_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    lines = setters_refused(tgen.gears["r1"])
    assert lines == [], lines
