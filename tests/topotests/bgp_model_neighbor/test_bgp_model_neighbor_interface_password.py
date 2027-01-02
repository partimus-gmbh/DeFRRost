#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The TCP MD5 password of an interface neighbor of the model, seen at r2.
r1 (bgpd --model) has the interface neighbor r1-eth0 in group
G, r2 the interface neighbor r2-eth0; the session runs over the IPv6 link-local
addresses, so the key is one of r1's link-local address of r2.

- G's password with r2's same key: the session comes up.
- The neighbor's own password over G's: r2 is told once (Cease "other
  configuration change") and stays down until it takes the same key.
- r2 with another key: no session, r2's segments fail r1's key at r1's
  kernel (TcpExtTCPMD5Failure grows); r2's key back: up.
- The neighbor's password removed: G's again, r2 is told once and comes
  up with G's key.
- G's password removed: no key at r1, r2 is told once; r2's signed
  segments arrive at r1 without a key there (TcpExtTCPMD5Unexpected
  grows); r2 without a key: up.
- An unrelated commit leaves the session.
- A key whose address is learned after the commit: r1's passive interface
  neighbor r1-late with a password, on an interface that does not exist at
  the commit; then the link r1-late to r2-late appears and r2 connects with
  the same key. r1 is passive, so only the key on r1's listening socket
  lets r2 in: bgpd installs it when it learns r2's link-local address
  (bgp_peer_conf_if_to_su_update(), bgpd/bgpd.c).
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

R1_IF = "r1-eth0"
R2_IF = "r2-eth0"
IFACE = "/interface-neighbor[interface='%s']" % R1_IF
GROUP = "/group[name='G']"
R1_LATE = "r1-late"
R2_LATE = "r2-late"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request)
    yield tgen
    tgen.stop_topology()


def r2_password(r2, password, name=R2_IF):
    "r2's key toward r1 on name, None: none."
    if password is None:
        remove(r2, "/interface-neighbor[interface='%s']/tcp-md5-password" % name)
    else:
        commit(
            r2,
            {"interface-neighbor": [{"interface": name, "tcp-md5-password": password}]},
        )


def kept_out(r1, r2, counter, since):
    """r2's session stays down while r1's kernel counts r2's segments in
    counter (keys that differ)."""
    wait_for(
        counter_grows(r1, counter, since), "r1's kernel does not drop r2's segments"
    )
    wait_for(not_established(r2, R2_IF), "r2 is up")


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_group_password_with_r2_s_same_key(tgen):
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
                    "timers": {"connect-retry": 1},
                    "tcp-md5-password": "secret1",
                }
            ],
        },
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["group"] = [
        {"name": "G", "remote-as": "external", "tcp-md5-password": "secret1"}
    ]
    tree["interface-neighbor"] = [{"interface": R1_IF, "group": "G"}]
    commit(r1, tree)
    wait_for(talks(r2, R2_IF, True), "r2 never reached r1 with G's key", count=90)


def test_the_neighbor_s_own_over_the_group_s(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    failures = tcp_ext(r1, "TCPMD5Failure")
    commit(
        r1,
        {"interface-neighbor": [{"interface": R1_IF, "tcp-md5-password": "secret2"}]},
    )
    wait_for(told(r2, R2_IF, before, CONFIG_CHANGE), "r2 was not told once")
    kept_out(r1, r2, "TCPMD5Failure", failures)
    r2_password(r2, "secret2")
    wait_for(
        back_up(r2, R2_IF, before), "r2 did not come up with the new key", count=90
    )


def test_r2_with_another_key(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    failures = tcp_ext(r1, "TCPMD5Failure")
    r2_password(r2, "other")
    kept_out(r1, r2, "TCPMD5Failure", failures)
    r2_password(r2, "secret2")
    wait_for(back_up(r2, R2_IF, before), "r2 did not come back with r1's key", count=90)


def test_the_neighbor_s_removed_the_group_s_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    remove(r1, IFACE + "/tcp-md5-password")
    wait_for(told(r2, R2_IF, before, CONFIG_CHANGE), "r2 was not told once")
    r2_password(r2, "secret1")
    wait_for(back_up(r2, R2_IF, before), "r2 did not come up with G's key", count=90)


def test_the_group_s_removed_no_key(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R2_IF)
    unexpected = tcp_ext(r1, "TCPMD5Unexpected")
    remove(r1, GROUP + "/tcp-md5-password")
    wait_for(told(r2, R2_IF, before, CONFIG_CHANGE), "r2 was not told once")
    kept_out(r1, r2, "TCPMD5Unexpected", unexpected)
    r2_password(r2, None)
    wait_for(back_up(r2, R2_IF, before), "r2 did not come up without a key", count=90)
    wait_for(talks(r2, R2_IF, True), "r2 lost extended next hop")


def test_an_unrelated_commit_leaves_the_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"group": [{"name": "G", "tcp-md5-password": "secret3"}]})
    r2_password(r2, "secret3")
    wait_for(established(r2, R2_IF), "r2 did not come up with G's new key", count=90)
    before = session(r2, R2_IF)
    commit(r1, {"update-group-coalesce-time": 1100})
    wait_for(stays_up(r2, R2_IF, before), "an unrelated commit touched r2's session")


def test_a_key_of_an_interface_that_comes_later(tgen):
    """The commit takes r1-late with its key before the interface exists;
    bgpd holds no address for it, so no key is installed then."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    late = {
        "interface": R1_LATE,
        "remote-as": "external",
        "tcp-md5-password": "late1",
        "transport": {"passive-mode": True},
    }
    commit(r1, {"interface-neighbor": [late]})

    def waits():
        got = neighbor(r1, R1_LATE)
        if got.get("bgpNeighborAddr") == "none":
            return None
        return "r1's neighbor on %s: %s" % (R1_LATE, got)

    wait_for(waits, "r1 does not run %s without an address" % R1_LATE)


def test_the_interface_appears_and_r2_comes_in_with_the_key(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises(
        "ip link add %s type veth peer name %s netns %d"
        % (R1_LATE, R2_LATE, r2.net.pid)
    )
    r1.cmd_raises("ip link set %s up" % R1_LATE)
    r2.cmd_raises("ip link set %s up" % R2_LATE)
    commit(
        r2,
        {
            "interface-neighbor": [
                {
                    "interface": R2_LATE,
                    "remote-as": "external",
                    "timers": {"connect-retry": 1},
                    "tcp-md5-password": "late1",
                }
            ]
        },
    )
    wait_for(
        talks(r2, R2_LATE, True),
        "r2 never came in on the new link with the key",
        count=120,
    )


def test_no_setter_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    lines = setters_refused(tgen.gears["r1"])
    assert lines == [], lines
