#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The TCP MD5 key of an interface neighbor follows its derived address from
one family to the other, in a classic bgpd
(test_bgp_model_neighbor_interface_v6only_password for the model). r2
(classic) has the passive interface neighbor r2-eth1 on a /31 link with a
password; r1 (bgpd --model) has the interface neighbor r1-eth1 with the
same key, and connects. Only the key on r2's listening socket at r1's
address lets r1 in.

- Both without ipv6-only: r2 derives 10.0.0.0, its key is there, r1 comes
  in over IPv4.
- Both v6only: r2 derives r1's link-local address, the key moves there and
  r1 comes in over link-local.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import start_two_links, talks
from neighbor_lib import (
    INSTANCE,
    backend,
    classic,
    commit,
    loads_ok,
    wait_for,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic peer"),
]

R1_IF = "r1-eth1"
R2_IF = "r2-eth1"
KEY = "v6key2"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request, r2_bgpd="bgpd")
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_r1_comes_in_over_ipv4_with_the_key(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s interface remote-as external\n"
        " neighbor %s timers connect 1\n"
        " neighbor %s password %s\n"
        " neighbor %s passive\n" % (R2_IF, R2_IF, R2_IF, KEY, R2_IF),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["interface-neighbor"] = [
        {"interface": R1_IF, "remote-as": "external", "tcp-md5-password": KEY}
    ]
    commit(r1, tree)
    wait_for(talks(r1, R1_IF, False), "r1 never came in over IPv4", count=90)


def test_v6only_the_key_moves_to_link_local(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"interface-neighbor": [{"interface": R1_IF, "ipv6-only": True}]})
    classic(r2, "router bgp 65002\n neighbor %s interface v6only\n" % R2_IF)
    wait_for(talks(r1, R1_IF, True), "r1 never came in over link-local", count=90)
