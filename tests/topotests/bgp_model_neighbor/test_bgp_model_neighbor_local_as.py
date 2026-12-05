#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
local-as of the model's neighbors, seen at the other routers.

r1 (AS 65001, model) has r2 (AS 65002) in peer-group G and r3 (AS 65003)
in none. r2 takes whatever AS r1 opens with (remote-as auto), so its
remoteAs is the AS of r1's OPEN. r2 announces 10.2.0.0/24, r3
10.3.0.0/24: r2 sees in the AS path of 10.3.0.0/24 what r1 sends
(prepend-instance-as-on-send), r3 in the one of 10.2.0.0/24 what r1 took
from r2 (prepend-on-receive).

- as-number alone at the group; at the neighbor with both options off
  under the group's other AS; an option alone changed; the AS alone
  changed with the options kept (bgpd itself resets nothing there, the
  owner's plan does); deleted at the neighbor (the group's AS and default
  options again) and at the group. Each one resets r2's session once.
- An unrelated commit leaves both sessions.
- dual-as: r2 expects r1's instance AS; without dual-as r2 refuses r1's
  OPEN (Bad Peer AS), with it r1 opens again with its instance AS. The
  AS in use is then not the configured one, and an unrelated commit
  leaves the session: the owner compares the configured local AS.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from identity_lib import path_has, refused_by, reset_once, start_dual_stack
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    R3,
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

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R2_PATH = "/neighbor[address='%s']" % R2
G_PATH = "/peer-group[name='G']"
# r1 refuses nothing here; r2 refuses r1's OPEN with this (bgp_debug.c)
BAD_PEER_AS = "OPEN Message Error/Bad Peer AS"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_dual_stack(request)
    yield tgen
    tgen.stop_topology()


def r2_classic(remote_as):
    "r2's instance toward r1 with remote_as, announcing 10.2.0.0/24."
    return (
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " no bgp network import-check\n"
        " neighbor %s remote-as %s\n"
        " neighbor %s timers connect 1\n"
        " address-family ipv4 unicast\n"
        "  network 10.2.0.0/24\n"
        " exit-address-family\n" % (R1, remote_as, R1)
    )


def opened_with(r2, asn):
    "A check: r2's session to r1 is Established, r1 opened it with asn."

    def check():
        got = neighbor(r2, R1)
        if got.get("bgpState") == "Established" and got.get("remoteAs") == asn:
            return None
        return "r2: the session to r1 is %s with AS %s, not %s" % (
            got.get("bgpState"),
            got.get("remoteAs"),
            asn,
        )

    return check


def seen(tgen, asn, sent, received):
    """r1 opened with asn, r2 sees sent as the AS path of 10.3.0.0/24 and
    r3 sees received as the one of 10.2.0.0/24."""
    r2, r3 = tgen.gears["r2"], tgen.gears["r3"]
    wait_for(opened_with(r2, asn), "r2 saw another AS")
    wait_for(path_has(r2, "10.3.0.0/24", "aspath", sent), "r2's AS path")
    wait_for(path_has(r3, "10.2.0.0/24", "aspath", received), "r3's AS path")


def change(tgen, apply):
    "apply() changes r1's tree; r2's session resets once, r3's stays."
    r2, r3 = tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    apply()
    wait_for(reset_once(r2, R1, before2), "r2's session did not reset once")
    wait_for(stays_up(r3, R1, before3), "the change touched r3's session")


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_without_local_as(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    classic(r2, r2_classic("auto"))
    classic(
        r3,
        "router bgp 65003\n"
        " no bgp ebgp-requires-policy\n"
        " no bgp network import-check\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s timers connect 1\n"
        " address-family ipv4 unicast\n"
        "  network 10.3.0.0/24\n"
        " exit-address-family\n" % (R1, R1),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["peer-group"] = [{"name": "G", "remote-as": 65002}]
    tree["neighbor"] = [
        {"address": R2, "peer-group": "G"},
        {"address": R3, "remote-as": 65003},
    ]
    commit(r1, tree)
    wait_for(established(r3, R1), "r3 never reached r1")
    seen(tgen, 65001, "65001 65003", "65001 65002")


def test_as_number_of_the_group(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    change(
        tgen,
        lambda: commit(
            r1, {"peer-group": [{"name": "G", "local-as": {"as-number": 65100}}]}
        ),
    )
    seen(tgen, 65100, "65100 65001 65003", "65001 65100 65002")


def test_the_neighbor_s_own_under_the_group_s_other(tgen):
    "The neighbor's AS with both options off; none of the group's unit is left."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    own = {
        "as-number": 65101,
        "prepend-on-receive": False,
        "prepend-instance-as-on-send": False,
    }
    change(tgen, lambda: commit(r1, {"neighbor": [{"address": R2, "local-as": own}]}))
    seen(tgen, 65101, "65101 65003", "65001 65002")


def test_one_option_changed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    option = {"prepend-instance-as-on-send": True}
    change(
        tgen,
        lambda: commit(r1, {"neighbor": [{"address": R2, "local-as": option}]}),
    )
    seen(tgen, 65101, "65101 65001 65003", "65001 65002")


def test_the_as_alone_changed(tgen):
    """The same options, another AS: bgpd's setter resets nothing there, the
    OPEN would keep the old AS until the next reset."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    other = {"as-number": 65102}
    change(tgen, lambda: commit(r1, {"neighbor": [{"address": R2, "local-as": other}]}))
    seen(tgen, 65102, "65102 65001 65003", "65001 65002")


def test_deleted_at_the_neighbor(tgen):
    "The group's AS again, with the group's options: their defaults."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    change(tgen, lambda: remove(r1, R2_PATH + "/local-as"))
    seen(tgen, 65100, "65100 65001 65003", "65001 65100 65002")


def test_deleted_at_the_group(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    change(tgen, lambda: remove(r1, G_PATH + "/local-as"))
    seen(tgen, 65001, "65001 65003", "65001 65002")


def test_an_unrelated_commit_leaves_both(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    commit(r1, {"update-group-coalesce-time": 1300})
    wait_for(stays_up(r2, R1, before2), "the commit touched r2's session")
    wait_for(stays_up(r3, R1, before3), "the commit touched r3's session")


def test_without_dual_as_r2_refuses_the_local_as(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(r2, "no router bgp 65002\n" + r2_classic("65001"))
    wait_for(opened_with(r2, 65001), "r2 expecting 65001 never reached r1")
    commit(r1, {"neighbor": [{"address": R2, "local-as": {"as-number": 65100}}]})
    wait_for(refused_by(r2, R1, BAD_PEER_AS), "r2 took r1's local AS")


def test_with_dual_as_r1_opens_with_the_instance_as(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"neighbor": [{"address": R2, "local-as": {"dual-as": True}}]})
    wait_for(opened_with(r2, 65001), "r1 did not fall back to its instance AS")


def test_an_unrelated_commit_leaves_the_dual_as_session(tgen):
    """bgpd now uses the instance's AS toward r2, the configured local AS
    is still 65100: nothing to apply, the session stays."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    commit(r1, {"update-group-coalesce-time": 1400})
    wait_for(stays_up(r2, R1, before), "the commit touched the dual-as session")
