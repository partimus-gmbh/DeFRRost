#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The neighbor shapes of the model that mgmtd refuses, with bgpd running and
with bgpd stopped, from the same code (bgpd/bgp_model_rules.c).

r1 runs mgmtd and bgpd in model mode (bgpd --model). Refused are a leaf
below a neighbor, interface neighbor or peer-group that bgpd does not
build yet and every range of dynamic neighbors, each by the path of the
leaf (the neighbors and peer-groups of a view are built,
test_bgp_model_neighbor_view_refused.py has their refusals); and the rules on the
resolved values of a neighbor: remote-as from the neighbor or its
peer-group, a shutdown message of at most 255 bytes, unicast and labeled
unicast of one AFI not both. Before this, mgmtd took all of these and bgpd
ignored them. Each refused commit leaves running and candidate as they
were, and with bgpd running, what bgpd holds ("show bgp state-text").

No session is tested here: the other modules of this suite test what
bgpd makes of an accepted neighbor.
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

# The texts of bgpd/bgp_model_rules.c.
NOT_BUILT = "this setting is not built yet in bgpd, remove it from the configuration"
MESSAGE = "% Shutdown message size exceeded 255"
REMOTE_AS = "remote-as: neither the neighbor nor its peer-group %s sets it"
BOTH = (
    "address-family/%s-unicast and address-family/%s-labeled-unicast are both "
    "enabled: a neighbor is in unicast or in labeled unicast of %s, not in both"
)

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
def wait_instance(router):
    out = state_text(router)
    return None if "router bgp 65001" in out else "bgpd shows no instance: %s" % out


def state_unchanged(router, before):
    """A check for edit_refused(): bgpd's state text is before. It asserts
    by itself."""

    def check():
        after = state_text(router)
        assert after == before, "bgpd's state changed: %s -> %s" % (before, after)

    return check


def mgmtd_log(router):
    return router.run("cat %s/mgmtd.log" % router.gearlogdir)


# What the refusals build on: G with remote-as and its member 192.0.2.2.
BASE = {
    "autonomous-system": 65001,
    "peer-group": [{"name": "G", "remote-as": "external"}],
    "neighbor": [{"address": "192.0.2.2", "peer-group": "G"}],
}


def neighbor(**leaves):
    "The neighbor 192.0.2.3 with remote-as and leaves, as a list of the instance."
    entry = {"address": "192.0.2.3", "remote-as": 65003}
    entry.update(leaves)
    return [entry]


def group(**leaves):
    "The peer-group G with leaves, as a list of the instance."
    entry = {"name": "G"}
    entry.update(leaves)
    return [entry]


def view(**leaves):
    "The view v1 with AS 65010 and leaves, as a list of the instance."
    entry = {"name": "v1", "autonomous-system": 65010}
    entry.update(leaves)
    return [entry]


# A range of dynamic neighbors in G.
RANGE = {"prefix": "192.0.2.0/24", "peer-group": "G"}

# IPv4 labeled unicast enabled; IPv6 unicast and labeled unicast enabled.
LABELED_V4 = {"ipv4-labeled-unicast": {"admin-state": "enable"}}
BOTH_V6 = {
    "ipv6-unicast": {"admin-state": "enable"},
    "ipv6-labeled-unicast": {"admin-state": "enable"},
}

# The data of a merge below BGP (below TOP for a view, edit_path()) and
# the text it is refused with.
# A not-built refusal names the path of the leaf: the leaf is checked by
# its last part, the path in front of it is libyang's.
# outbound-route-filter is refused (weight is built)
ORF = {"outbound-route-filter": "receive"}
REFUSED = [
    (
        {"neighbor": neighbor(**{"address-family": {"ipv6-unicast": ORF}})},
        "/outbound-route-filter: " + NOT_BUILT,
    ),
    # a family leaf of G
    (
        {"peer-group": group(**{"address-family": {"ipv4-unicast": ORF}})},
        "/outbound-route-filter: " + NOT_BUILT,
    ),
    (
        {"neighbor": neighbor(**{"address-family": {"ipv4-unicast": ORF}})},
        "/outbound-route-filter: " + NOT_BUILT,
    ),
    (
        {
            "interface-neighbor": [
                {
                    "interface": "r1-eth0",
                    "remote-as": "external",
                    "address-family": {"ipv4-unicast": ORF},
                }
            ]
        },
        "/outbound-route-filter: " + NOT_BUILT,
    ),
    (
        {"dynamic-neighbors": {"range": [RANGE]}},
        "/peer-group: " + NOT_BUILT,
    ),
    # a leaf of a view's neighbor that bgpd does not build (the neighbors
    # and peer-groups of a view are built)
    # weight is built, outbound-route-filter instead
    (
        {
            "view": view(
                neighbor=[
                    {
                        "address": "192.0.2.3",
                        "remote-as": 65003,
                        "address-family": {"ipv4-unicast": ORF},
                    }
                ]
            )
        },
        "/outbound-route-filter: " + NOT_BUILT,
    ),
    (
        {
            "peer-group": [{"name": "H"}],
            "neighbor": [{"address": "192.0.2.3", "peer-group": "H"}],
        },
        "neighbor 192.0.2.3: " + REMOTE_AS % "H",
    ),
    (
        {"peer-group": group(**{"shutdown-message": TOO_LONG})},
        "neighbor 192.0.2.2: " + MESSAGE,
    ),
    (
        {"neighbor": neighbor(**{"shutdown-message": TOO_LONG})},
        "neighbor 192.0.2.3: " + MESSAGE,
    ),
    (
        {"peer-group": group(**{"address-family": LABELED_V4})},
        "neighbor 192.0.2.2: " + BOTH % ("ipv4", "ipv4", "IPv4"),
    ),
    (
        {"neighbor": neighbor(**{"address-family": BOTH_V6})},
        "neighbor 192.0.2.3: " + BOTH % ("ipv6", "ipv6", "IPv6"),
    ),
]

IDS = [
    "neighbor-leaf-not-built",
    "peer-group-leaf-not-built",
    "family-leaf-not-built",
    "interface-neighbor-leaf-not-built",
    "dynamic-neighbors",
    "view-neighbor-leaf-not-built",
    "remote-as-unresolved",
    "shutdown-message-of-the-group",
    "shutdown-message-of-the-neighbor",
    "ipv4-unicast-and-labeled-by-layers",
    "ipv6-unicast-and-labeled",
]


def test_the_configuration_loads(tgen):
    "vtysh -f /etc/frr/frr.conf exits 0 on the model-mode router."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])


def edit_path(data):
    "The path below which data is merged: TOP for a view, else BGP."
    return TOP if "view" in data else BGP


def test_the_base_instance_runs(tgen):
    "The instance with G and its member, which bgpd takes."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    edit_ok(r1, "merge", BGP, {MODULE: BASE})
    assert wait_instance(r1) is None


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
    assert wait_instance(r1) is None
    failed = [
        line for line in mgmtd_log(r1)[before:].splitlines() if INIT_FAILED in line
    ]
    assert failed == [], failed
