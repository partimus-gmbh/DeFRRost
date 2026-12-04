#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The router ID bgpd keeps from zebra over a restart of zebra.

r1 runs bgpd --model. Its only eligible IPv4 address, 192.0.2.1 on
r1-eth0, is set in the kernel and not in the configuration
(r1/frr-kernel-address.conf), so a restarted zebra does not get it back
from mgmtd. zebra is stopped, the address goes, zebra starts again with no
router ID: it tells a registration nothing then (zread_router_id_add()).
bgpd forgets the router IDs of the zebra that went away: a view made then
starts without a router ID instead of the old zebra's. A view that ran
before keeps the router ID it runs with until zebra tells another.
"""

import json

import pytest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BGP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"
ADDRESS = "192.0.2.1/24"
ZEBRA_ID = "192.0.2.1"
NO_ID = "0.0.0.0"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        "frr-kernel-address.conf", extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    # after the start: it flushes the addresses of the interfaces
    # (removeIPs() in lib/topotest.py)
    tgen.gears["r1"].cmd_raises("ip address add %s dev r1-eth0" % ADDRESS)
    yield tgen
    tgen.stop_topology()


def view_as(name, number):
    "The JSON of a merge of a view at /frr-bgp:bgp."
    return {MODULE: {"view": [{"name": name, "autonomous-system": number}]}}


def router_id(router, name):
    "The router ID of the view name, None while bgpd shows no such view."
    out = router.vtysh_cmd("show ip bgp view %s json" % name)
    try:
        return json.loads(out).get("routerId")
    except ValueError as error:
        raise AssertionError("view %s: no JSON (%s):\n%s" % (name, error, out))


@retry(retry_timeout=30)
def wait_router_ids(router, want):
    "Each view of want (a name to a router ID) runs with its router ID."
    got = {name: router_id(router, name) for name in want}
    return None if got == want else "router IDs %s where %s was due" % (got, want)


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


@retry(retry_timeout=60)
def wait_bgpd_on_zebra(router):
    "bgpd is a client of the zebra that runs now."
    out = router.cmd("vtysh -c 'show zebra client summary'")
    return None if "bgp" in out else "bgpd is no client of zebra: %s" % out


def start_zebra(router):
    """Start zebra again. It takes what mgmtd sends it, frr.conf is not
    loaded (it holds no address anyway)."""
    error = router.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "%s: starting zebra: %s" % (router.name, error)


def test_bgpd_is_a_backend(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    assert wait_bgpd_on_zebra(r1) is None


def test_a_view_has_zebras_router_id(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, view_as("v1", 65010))
    assert wait_router_ids(r1, {"v1": ZEBRA_ID}) is None


def test_a_view_made_after_zebra_came_back_without_an_address(tgen):
    """zebra comes back without an eligible address: a view made then has
    no router ID, not the one of the zebra that went away."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    try:
        r1.cmd_raises("ip address del %s dev r1-eth0" % ADDRESS)
    finally:
        start_zebra(r1)
    assert wait_bgpd_on_zebra(r1) is None
    edit_ok(r1, "merge", BGP, view_as("v2", 65020))
    assert (
        wait_router_ids(r1, {"v1": ZEBRA_ID, "v2": NO_ID}) is None
    ), "the new view has the router ID of the zebra that went away"


def test_the_next_router_id_of_zebra_reaches_the_views(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip address add %s dev r1-eth0" % ADDRESS)
    assert wait_router_ids(r1, {"v1": ZEBRA_ID, "v2": ZEBRA_ID}) is None
