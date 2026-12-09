# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The prefix of a path in the JSON detail of a nexthop is the prefix of its
route and nothing else. bgp_show_nexthop_paths() (bgpd/bgp_nexthop.c)
wrote it with %pBD, which in a development build (DEV_BUILD) prints the
address of the route node behind the prefix; in another build the two
print the same, so this module detects it only in a
development build.

A network of IPv4 unicast with the import check on puts its path into the
import check table of the instance at once (bgp_static_update(), no
session and no zebra reply needed), and `show bgp import-check-table
detail json` prints that path.
"""

import os
import sys

import pytest
from lib import topotest, vty_recorder
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from instance_tables import strict_json

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"

PREFIX = "10.77.0.0/24"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def path_prefixes(r1):
    """The prefix of every path of the import check table of the default
    instance, from its JSON detail."""
    enable, reply = vty_recorder.Recorder(r1).run(
        ["enable", "show bgp import-check-table detail json"]
    )
    assert (enable.code, reply.code) == (
        vty_recorder.CMD_SUCCESS,
        vty_recorder.CMD_SUCCESS,
    ), (enable, reply)
    document = strict_json(vty_recorder.text(reply.output))
    prefixes = []
    for family in document.values():
        for nexthop in family.values():
            prefixes += [path["prefix"] for path in nexthop.get("paths", [])]
    return prefixes


def test_nexthop_path_prefix_json(tgen):
    "The JSON prefix of the network's path is its prefix, as configured."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    bgp = {
        "network-requires-rib-route": True,
        "address-family": {"ipv4-unicast": {"network": [{"prefix": PREFIX}]}},
    }
    edit_ok(
        r1,
        "merge",
        "/frr-services:services",
        {"frr-services:services": {"l3vpn": [{"name": "default", "frr-bgp:bgp": bgp}]}},
    )
    try:
        # the commit reaches bgpd after mgmtd answers
        _, got = topotest.run_and_expect(lambda: path_prefixes(r1), [PREFIX], 20, 0.5)
        assert got == [PREFIX]
    finally:
        edit_ok(
            r1,
            "remove",
            BGP + "/address-family/ipv4-unicast/network[prefix='%s']" % PREFIX,
        )
