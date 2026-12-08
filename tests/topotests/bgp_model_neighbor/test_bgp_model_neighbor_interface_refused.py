#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The interface neighbors that mgmtd refuses, with bgpd running and
with bgpd stopped, from the same code (bgpd/bgp_model_rules.c): an
interface neighbor of a view (out of scope: a view shares the interfaces of
the default VRF with l3vpn default), an interface neighbor and a
peer-group of one name (bgpd looks both up by it), a leaf bgpd does not
build yet (by its path), and the rules of every neighbor (remote-as, the
shutdown message in bytes). Each refused commit leaves running and
candidate as they were, and with bgpd running, what bgpd holds ("show bgp
state-text"); a bgpd started after the refusals takes what mgmtd holds.

The rules of the kind on the leaves (connected-check,
ebgp-multihop, ttl-security-hops, the source, extended-next-hop false,
bind-interface): extended-next-hop false here, the unit test
tests/bgpd/test_bgp_model_neighbor_rules.c covers each through the walk.
"""

import pytest
from lib.mgmt_edit import config_loads_ok, edit_ok, edit_refused
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# The instance of the default VRF, and the top that holds the views.
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
TOP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"

# mgmtd's warning on a refused initial transfer (mgmtd/mgmt_txn_cfg.c)
INIT_FAILED = "Initial config of 'bgpd' failed"

# The texts of bgpd/bgp_model_rules.c and bgpd/bgp_model.h.
NOT_BUILT = "this setting is not built yet in bgpd, remove it from the configuration"
VIEW = (
    "a view has no interface neighbors: it shares the interfaces of the default "
    "VRF with l3vpn default, use a neighbor by its address"
)
SAME_NAME = (
    "a peer-group has the same name: bgpd finds a neighbor on an interface and a "
    "peer-group by one name"
)
REMOTE_AS = "remote-as: neither the neighbor nor its peer-group %s sets it"
ENHE = (
    "capability/extended-next-hop false: an interface neighbor carries IPv4 routes "
    "with an IPv6 next hop (RFC 8950)"
)
MESSAGE = "% Shutdown message size exceeded 255"

# 128 characters of 2 bytes each in UTF-8: the YANG length (characters)
# takes it, the message (bytes) does not.
TOO_LONG = "é" * 128


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        "frr-refused.conf", extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def adapters(router):
    return router.vtysh_cmd("show mgmt backend-adapter all")


@retry(retry_timeout=30)
def wait_backend(router):
    out = adapters(router)
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


@retry(retry_timeout=30)
def wait_no_backend(router):
    out = adapters(router)
    return None if "bgpd" not in out else "bgpd is still a backend of mgmtd: %s" % out


def state_text(router):
    return router.vtysh_cmd("show bgp state-text")


@retry(retry_timeout=30)
def wait_interface_neighbor(router):
    out = state_text(router)
    if "neighbor r1-eth0 interface" in out:
        return None
    return "bgpd shows no interface neighbor: %s" % out


def state_unchanged(router, before):
    """A check for edit_refused(): bgpd's state text is before. It asserts
    by itself."""

    def check():
        after = state_text(router)
        assert after == before, "bgpd's state changed: %s -> %s" % (before, after)

    return check


def mgmtd_log(router):
    return router.run("cat %s/mgmtd.log" % router.gearlogdir)


# What the refusals build on: G with remote-as and its member on r1-eth0.
BASE = {
    "autonomous-system": 65001,
    "peer-group": [{"name": "G", "remote-as": "external"}],
    "interface-neighbor": [{"interface": "r1-eth0", "peer-group": "G"}],
}


def interface_neighbor(name="r1-eth0", **leaves):
    "The interface neighbor on name with leaves, as a list of the instance."
    entry = {"interface": name}
    entry.update(leaves)
    return [entry]


# The data of a merge below BGP (below TOP for a view, edit_path()) and
# the text it is refused with.
REFUSED = [
    (
        {
            "view": [
                {
                    "name": "v1",
                    "autonomous-system": 65010,
                    "interface-neighbor": interface_neighbor(
                        **{"remote-as": "external"}
                    ),
                }
            ]
        },
        "view v1: /frr-bgp:bgp/view[name='v1']/interface-neighbor"
        "[interface='r1-eth0']: " + VIEW,
    ),
    (
        {"peer-group": [{"name": "r1-eth0", "remote-as": "external"}]},
        "interface-neighbor r1-eth0: " + SAME_NAME,
    ),
    (
        {
            "peer-group": [{"name": "r1-eth9", "remote-as": "external"}],
            "interface-neighbor": interface_neighbor(
                "r1-eth9", **{"remote-as": "external"}
            ),
        },
        "interface-neighbor r1-eth9: " + SAME_NAME,
    ),
    (
        {
            "peer-group": [{"name": "H"}],
            "interface-neighbor": interface_neighbor("r1-eth8", **{"peer-group": "H"}),
        },
        "interface-neighbor r1-eth8: " + REMOTE_AS % "H",
    ),
    # outbound-route-filter is refused (weight is built)
    (
        {
            "interface-neighbor": interface_neighbor(
                **{
                    "address-family": {
                        "ipv4-unicast": {"outbound-route-filter": "receive"}
                    }
                }
            )
        },
        "/outbound-route-filter: " + NOT_BUILT,
    ),
    (
        {
            "interface-neighbor": interface_neighbor(
                **{"capability": {"extended-next-hop": False}}
            )
        },
        "interface-neighbor r1-eth0: " + ENHE,
    ),
    (
        {"interface-neighbor": interface_neighbor(**{"shutdown-message": TOO_LONG})},
        "interface-neighbor r1-eth0: " + MESSAGE,
    ),
]

IDS = [
    "view-interface-neighbor",
    "peer-group-named-as-an-interface-neighbor",
    "interface-neighbor-named-as-a-peer-group",
    "remote-as-unresolved",
    "leaf-not-built",
    "extended-next-hop-false",
    "shutdown-message",
]


def test_the_configuration_loads(tgen):
    "vtysh -f /etc/frr/frr.conf exits 0 on the model-mode router."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])


def edit_path(data):
    "The path below which data is merged: TOP for a view, else BGP."
    return TOP if "view" in data else BGP


def test_the_interface_neighbor_runs(tgen):
    "The instance with G and its member on r1-eth0, which bgpd takes."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    edit_ok(r1, "merge", BGP, {MODULE: BASE})
    assert wait_interface_neighbor(r1) is None


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_with_bgpd(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" in adapters(r1)
    path = edit_path(data)
    edit_refused(
        r1,
        "merge",
        path,
        {MODULE: data},
        message,
        path,
        unchanged=state_unchanged(r1, state_text(r1)),
    )


def test_bgpd_stops(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd"])
    assert wait_no_backend(r1) is None


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_while_bgpd_is_away(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" not in adapters(r1)
    path = edit_path(data)
    edit_refused(r1, "merge", path, {MODULE: data}, message, path)


def test_bgpd_takes_the_configuration_at_its_start(tgen):
    "What mgmtd holds after the refusals is what a new bgpd takes in full."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = len(mgmtd_log(r1))
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    assert wait_backend(r1) is None
    assert wait_interface_neighbor(r1) is None
    failed = [
        line for line in mgmtd_log(r1)[before:].splitlines() if INIT_FAILED in line
    ]
    assert failed == [], failed
