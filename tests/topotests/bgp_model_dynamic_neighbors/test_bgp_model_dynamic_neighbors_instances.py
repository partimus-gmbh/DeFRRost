#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Dynamic neighbors of a view and of a tenant of the model. r1 runs mgmtd
and bgpd in model mode; r2 (classic) shares 192.0.2.0/24 with it, r3
(classic) shares 198.51.100.0/24 with its VRF blue, the VRF of l3vpn blue.
Neither instance has a configured neighbor: only the range makes their
listener, and its removal ends the session.

The TCP MD5 key of a prefix on the listener the view and the default
instance share stays while an owner wants it: a range with a password moved
from the view to the default instance in one commit, a configured neighbor
removed beside a range of its one address.
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from dynamic_lib import (
    BGP,
    INSTANCE,
    MODULE,
    R1,
    UNCONFIGURED,
    established,
    backend,
    classic,
    commit,
    group,
    loads_ok,
    ranges,
    session,
    summary_of,
    told_down,
    wait_for,
)
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1_BLUE = "198.51.100.1"
R3_BLUE = "198.51.100.3"
R2 = "192.0.2.2"
SERVICES = "/frr-services:services"
VIEW = "/frr-bgp:bgp/view[name='v1']"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add blue type vrf table 10")
    r1.cmd_raises("ip link set blue up")
    r1.cmd_raises("ip link set r1-eth1 master blue")
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr-instances.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.gears["r2"].load_frr_config(extra_daemons=["bgpd"])
    tgen.gears["r3"].load_frr_config(
        os.path.join(CWD, "r3/frr-instances.conf"), extra_daemons=["bgpd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def summary_peer(router, command, address):
    "The summary entry of address in the answer of command (summary_of())."
    return summary_of(router, command)["peers"].get(address)


def dynamic_in(router, command, address):
    "A check: the summary of command has address, Established and dynamic."

    def check():
        got = summary_peer(router, command, address)
        if not got:
            return "%s: no peer %s in %s" % (router.name, address, command)
        if got.get("state") != "Established" or not got.get("dynamicPeer"):
            return "%s: the peer %s: %s" % (router.name, address, got)
        return None

    return check


def no_listener(router, name):
    "A check: router has no BGP listener of the instance name."

    def check():
        out = router.vtysh_cmd("show bgp listeners")
        if not out.startswith("Name"):
            return "%s: no listener table: %s" % (router.name, out)
        if re.search(r"^%s\s" % re.escape(name), out, re.M):
            return "%s still listens for %s:\n%s" % (router.name, name, out)
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_a_range_of_a_view(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, dict(INSTANCE))
    view = {
        "name": "v1",
        "autonomous-system": 65010,
        "ebgp-requires-policy": False,
        "group": [group("G", "external")],
    }
    view.update(ranges(("192.0.2.2/32", "G")))
    commit(r1, {"view": [view]})
    classic(
        r2,
        "router bgp 65002\n no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as 65010\n neighbor %s timers connect 1\n" % (R1, R1),
    )
    wait_for(
        dynamic_in(r1, "show bgp view v1 ipv4 unicast summary json", R2),
        "r2 as a dynamic neighbor of the view",
    )
    before = session(r2, R1)
    edit_ok(r1, "remove", VIEW + "/dynamic-neighbors")
    wait_for(told_down(r2, R1, before, UNCONFIGURED), "r2 after the view's range went")


def test_a_range_with_a_password_moved_from_the_view_keeps_its_key(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(
        r1,
        {
            "group": [group("D", 65002, **{"tcp-md5-password": "move-secret"})],
            "view": [
                {
                    "name": "v1",
                    "group": [
                        group("G", "external", **{"tcp-md5-password": "move-secret"})
                    ],
                    "dynamic-neighbors": {
                        "range": [{"prefix": "192.0.2.2/32", "group": "G"}]
                    },
                }
            ],
        },
    )
    classic(r2, "router bgp 65002\n neighbor %s password move-secret\n" % R1)
    wait_for(
        dynamic_in(r1, "show bgp view v1 ipv4 unicast summary json", R2),
        "r2 as a dynamic neighbor of the view with the key",
    )
    edits_ok(
        r1,
        [
            ("remove", VIEW + "/dynamic-neighbors", None),
            ("merge", BGP, {MODULE: ranges(("192.0.2.2/32", "D"))}),
        ],
    )
    classic(r2, "router bgp 65002\n neighbor %s remote-as 65001\n" % R1)
    wait_for(
        dynamic_in(r1, "show bgp ipv4 unicast summary json", R2),
        "r2 as a dynamic neighbor of the default instance with the key",
    )


def test_a_configured_neighbor_removed_beside_its_range_keeps_the_key(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(
        r1,
        {
            "neighbor": [
                {
                    "address": R2,
                    "remote-as": 65002,
                    "tcp-md5-password": "move-secret",
                    "transport": {"passive-mode": True},
                }
            ]
        },
    )
    wait_for(established(r1, R2), "r2 as a configured neighbor with the key")
    edit_ok(r1, "remove", BGP + "/neighbor[address='%s']" % R2)
    wait_for(
        dynamic_in(r1, "show bgp ipv4 unicast summary json", R2),
        "r2 back as a dynamic neighbor with the key",
    )
    edits_ok(r1, [("remove", BGP + "/dynamic-neighbors", None)])
    classic(r2, "router bgp 65002\n no neighbor %s\n" % R1)


def test_a_range_of_a_tenant(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    tenant = {
        "autonomous-system": 65001,
        "ebgp-requires-policy": False,
        "group": [group("G", 65003)],
    }
    tenant.update(ranges(("198.51.100.0/24", "G")))
    edit_ok(
        r1,
        "merge",
        SERVICES,
        {
            "frr-services:services": {
                "l3vpn": [{"name": "blue", "vrf": "blue", "frr-bgp:bgp": tenant}]
            }
        },
    )
    classic(
        r3,
        "router bgp 65003\n no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as 65001\n neighbor %s timers connect 1\n"
        % (R1_BLUE, R1_BLUE),
    )
    wait_for(
        dynamic_in(r1, "show bgp vrf blue ipv4 unicast summary json", R3_BLUE),
        "r3 as a dynamic neighbor of the tenant",
    )
    before = session(r3, R1_BLUE)
    edit_ok(
        r1,
        "remove",
        SERVICES + "/l3vpn[name='blue']/frr-bgp:bgp/dynamic-neighbors",
    )
    wait_for(
        told_down(r3, R1_BLUE, before, UNCONFIGURED), "r3 after the tenant's range went"
    )
    wait_for(no_listener(r1, "blue"), "the tenant's listener after its range went")
    assert BGP
