#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A commit that deletes the static routes of a vrf entry takes away every
route of the vrf entry and leaves staticd able to take them again.

The vrf entries hold routes of each table staticd keeps: IPv4 unicast with
routes that branch the table, IPv4 multicast (ip mroute), IPv6 unicast
with source-specific routes, in the default VRF, in VRF red and in a VRF
that does not exist in the kernel. The routes of each are deleted by one
native edit of mgmtd. staticd keeps running, zebra loses those routes and
keeps the others, the VRF that comes up later gets none of the routes it
had, and the same configuration applied again brings every route back
and goes the same way.
"""

import os

import pytest
from lib import static_model
from lib.common_config import retry
from lib.mgmt_edit import edits_ok, native_edit_ok
from lib.topogen import Topogen
from lib.topotest import platform_has_vrf

pytestmark = [pytest.mark.staticd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

ENTRY = "/frr-vrf:vrf[name='%s']/frr-static:static-routes"
# the static routes of the configuration, as test_entry_delete() found them
LOADED = {}

# (show command, prefixes): the routes of each vrf entry as zebra shows them.
# zebra's JSON keys a source-specific route by its source prefix.
DEFAULT = [
    ("show ip route static json", ["10.0.1.0/24", "10.0.2.0/24", "10.1.0.0/16"]),
    ("show ip route mrib static json", ["10.9.1.0/24", "10.9.2.0/24"]),
    (
        "show ipv6 route static json",
        [
            "2001:db8:10::/64",
            "2001:db8:11::/64",
            "2001:db8:30::/64",
            "2001:db8:31::/64",
        ],
    ),
]
RED = [("show ip route vrf red static json", ["10.2.1.0/24", "10.2.2.0/24"])]
GONE = [("show ip route vrf gone static json", ["10.3.1.0/24", "10.3.2.0/24"])]


def setup_module(module):
    if not platform_has_vrf():
        pytest.skip("platform does not support VRF")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",), "s2": ("r1",)}, request.module.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.net.add_l3vrf("red", 10)
    r1.net.attach_iface_to_l3vrf("r1-eth0", "red")
    r1.load_frr_config(os.path.join(CWD, "r1/entry_delete.conf"))

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def zebra_prefixes(r1, show):
    "The prefixes zebra shows for show, a JSON show command."
    return set(r1.vtysh_cmd(show, isjson=True))


@retry(retry_timeout=30, initial_wait=0.5)
def check_routes(r1, tables, present):
    "Every route of tables is in zebra (present) or none is."
    for show, prefixes in tables:
        got = zebra_prefixes(r1, show)
        for prefix in prefixes:
            assert (prefix in got) == present, "%s: %s %s in %s" % (
                show,
                prefix,
                "missing" if present else "still",
                sorted(got),
            )


def staticd_runs(r1):
    "staticd and the other daemons still run."
    assert r1.check_router_running() == "", r1.check_router_running()


def test_entry_delete(tgen):
    "Deleting the routes of a vrf entry takes them away, staticd stays."
    r1 = tgen.gears["r1"]
    check_routes(r1, DEFAULT + RED, True)
    LOADED.update(static_model.running(r1))

    native_edit_ok(r1, "delete", ENTRY % "default")
    staticd_runs(r1)
    check_routes(r1, DEFAULT, False)
    check_routes(r1, RED, True)

    native_edit_ok(r1, "delete", ENTRY % "red")
    native_edit_ok(r1, "delete", ENTRY % "gone")
    staticd_runs(r1)
    check_routes(r1, RED, False)


def test_vrf_up_gets_no_deleted_route(tgen):
    """The VRF that did not exist comes up: a route configured now reaches
    it, the routes deleted before do not."""
    r1 = tgen.gears["r1"]
    r1.net.add_l3vrf("gone", 30)
    static_model.config(
        r1, "configure terminal\nip route 10.3.9.0/24 blackhole vrf gone\n"
    )
    check_routes(r1, [("show ip route vrf gone static json", ["10.3.9.0/24"])], True)
    check_routes(r1, GONE, False)
    staticd_runs(r1)


def test_entries_again(tgen):
    "The same configuration applied again brings every route back."
    r1 = tgen.gears["r1"]
    edits_ok(r1, static_model.edits(static_model.running(r1), LOADED))
    check_routes(r1, DEFAULT + RED + GONE, True)
    staticd_runs(r1)


def test_entry_delete_again(tgen):
    "The routes made again go as the first ones did."
    r1 = tgen.gears["r1"]
    for vrf in ("default", "red", "gone"):
        native_edit_ok(r1, "delete", ENTRY % vrf)
    staticd_runs(r1)
    check_routes(r1, DEFAULT + RED + GONE, False)
