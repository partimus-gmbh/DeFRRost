#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Which of r1's instances takes a connection that r2 opens. r1
(bgpd --model) runs the base instance (AS 65001) and the view v1 (AS
65010); its neighbor r2 is passive and has a TCP MD5 password, so only a
connection r2 opens, signed, and accepted by the instance that holds r2's
address can bring the session up. r2 (classic, remote-as external) shows
which instance talks to it by the AS.

Classic bgpd looks a connection of the default VRF up in the instance of
the default VRF that holds the address (bgp_accept(),
bgp_get_instance_for_inc_conn()), not in the base instance alone, so a
passive neighbor of a view comes up beside a base instance.

- The view's passive neighbor beside the base instance: r2 talks to AS
  65010.
- The view's neighbor removed: r2 is told once, and every new connection
  of r2 is turned away (no instance has its address any more, and the key
  went with the neighbor: r2's signed segments arrive at r1 unexpected).
- The address in the base instance: r2's new connection is the base's.
- The address moves from the base instance to the view, and back, each in
  one commit: the instance that loses it lets it go before the other makes
  it (bgpd refuses an address another instance of the default VRF holds).
- A view without a base instance: r2 talks to the view.
"""

import os
import sys

import pytest
from lib.mgmt_edit import edit_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import told
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    R1,
    R2,
    backend,
    commit,
    loads_ok,
    remove,
    session,
    start,
    wait_for,
)
from view_lib import (
    BASE_AS,
    DECONFIGURED,
    NET2,
    VIEW_AS,
    classic_external,
    md5_unexpected,
    md5_unexpected_grows,
    stays_down,
    talks_to,
    view,
    view_path,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PASSWORD = "n6-secret"
# r2 as a passive neighbor with the password, in whichever instance
R2_PASSIVE = {
    "address": R2,
    "remote-as": 65002,
    "transport": {"passive-mode": True},
    "tcp-md5-password": PASSWORD,
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def tree(base=True, in_base=False, in_view=False):
    """The whole of r1's /frr-bgp:bgp: the base instance (base), the view
    v1, and r2 in the base instance (in_base) or in the view (in_view)."""
    data = dict(INSTANCE) if base else {}
    if in_base:
        data["neighbor"] = [R2_PASSIVE]
    data["view"] = [view(neighbor=[R2_PASSIVE]) if in_view else view()]
    return data


def replace(r1, data):
    "Replace r1's /frr-bgp:bgp by data in one commit."
    edit_ok(r1, "replace", BGP, {MODULE: data})


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_a_passive_view_neighbor_beside_the_base_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic_external(r2, 65002, NET2, " neighbor %s password %s\n" % (R1, PASSWORD))
    replace(r1, tree(in_view=True))
    wait_for(talks_to(r2, R1, VIEW_AS), "r1 did not take r2's connection", count=90)


def test_after_the_removal_no_instance_takes_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    remove(r1, view_path() + "/neighbor[address='%s']" % R2)
    wait_for(told(r2, R1, before, DECONFIGURED), "r2 was not told the removal")
    unexpected = md5_unexpected(r1)
    wait_for(md5_unexpected_grows(r1, unexpected), "r1 still has r2's key")
    wait_for(stays_down(r2, R1), "an instance of r1 took r2's new connection")


def test_a_new_connection_after_the_removal_is_the_base_instances(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"neighbor": [R2_PASSIVE]})
    wait_for(talks_to(r2, R1, BASE_AS), "the base did not take r2", count=90)


def test_the_address_moves_to_the_view_in_one_commit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    replace(r1, tree(in_view=True))
    wait_for(talks_to(r2, R1, VIEW_AS), "the view did not take r2", count=90)


def test_the_address_moves_to_the_base_instance_in_one_commit(tgen):
    """The base instance is applied before the views: without the removals
    first, its make of r2 met the view's r2 still there."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    replace(r1, tree(in_base=True))
    wait_for(talks_to(r2, R1, BASE_AS), "the base did not take r2", count=90)


def test_a_view_without_a_base_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    replace(r1, tree(base=False, in_view=True))
    wait_for(talks_to(r2, R1, VIEW_AS), "the view did not take r2", count=90)
